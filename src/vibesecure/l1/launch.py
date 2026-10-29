"""Ways code gets started that are not an HTTP route: the other entry points.

Found from what the repo itself says, with no list of frameworks:

- `console_script` and `plugin_entry`: a function a manifest names. `[project.scripts]`,
  `[project.gui-scripts]`, `[tool.poetry.scripts]` and `console_scripts` in setup.cfg give commands
  (`mycli = "pkg.cli:main"`); `[project.entry-points.<group>]` gives functions another program
  loads by name (a plugin, a hook).
- `bin`: a file `package.json` lists under `bin`; running the command runs the file.
- `main_guard`: `if __name__ == "__main__":` (Python) or `if (require.main === module)`
  (JavaScript). The file's top-level code, and each repo function called inside the guard, runs
  when the file is run as a program. `module_main`: a `__main__.py`, run by `python -m pkg`.
- `registered`: a function a third-party library was given by decorator (`@app.command()`,
  `@scheduler.scheduled_job(...)`, `@bot.event`). The library calls it; nothing in the repo does.
- `callback`: a function passed as an argument to a third-party call (a handler, a consumer, a
  hook). Same reason.

Standard-library decorators and callbacks (`@lru_cache`, `Thread(target=...)`) are not entry points
of their own: the first is not one and the second is what the concurrency pass records as a spawn.

What kind of caller it is (a person at a command line, a message queue, a scheduler, a model) is
not decided here: that depends on what the library does, which is for the labelling stages. These
facts say that something outside the repo's own code calls the function, and where that is written.
"""

import json
import re
import tomllib
from collections import defaultdict
from configparser import ConfigParser, Error as ConfigError
from dataclasses import dataclass
from pathlib import Path, PurePosixPath

from vibesecure.l1.endpoints import EndpointDef
from vibesecure.l1.inventory import is_test_path
from vibesecure.l1.parse import JS_FAMILY, ParsedFile
from vibesecure.l1.resolve.callgraph import CodeGraph

MAX_MANIFEST_BYTES = 500_000
_TARGET = re.compile(r"^\s*([\w.\-]+)\s*:\s*([\w.]+)")
STDLIB = "stdlib:python"


@dataclass(frozen=True)
class LaunchPoint:
    function: str  # a definition id; `file::<module>` when the whole file runs
    kind: str
    via: str  # what says so, in words
    file: str  # where it is written (the manifest, the guard, the decorator)
    line: int
    start_byte: int
    end_byte: int
    confidence: float


def _module_index(cg: CodeGraph) -> dict[str, list[str]]:
    """Dotted module name -> files that could be it. `src/pkg/cli.py` is `pkg.cli`, `src.pkg.cli` and `cli`."""
    out: dict[str, list[str]] = defaultdict(list)
    for file in cg.by_file:
        if not file.endswith(".py"):
            continue
        parts = list(PurePosixPath(file).with_suffix("").parts)
        if parts and parts[-1] == "__init__":
            parts = parts[:-1]
        for i in range(len(parts)):
            out[".".join(parts[i:])].append(file)
    return out


def _find_function(cg: CodeGraph, modules: dict[str, list[str]], module: str, attr: str) -> str | None:
    """`pkg.cli:main` -> the definition id, or None. The shallowest file wins when a name fits several."""
    for file in sorted(modules.get(module, ()), key=lambda f: (f.count("/"), f)):
        d = cg.definitions.get(f"{file}::{attr}")
        if d is not None and d.kind == "function":
            return d.id
    return None


def _line_of(text: str, needle: str) -> tuple[int, int, int]:
    """(line, start byte, end byte) of the first place a manifest writes this entry."""
    start = text.find(needle)
    if start < 0:
        return 1, 0, 0
    data = text.encode()
    byte = len(text[:start].encode())
    return text.count("\n", 0, start) + 1, byte, min(len(data), byte + len(needle.encode()))


def _read(root: Path, rel: str) -> str:
    try:
        return (root / rel).read_bytes()[:MAX_MANIFEST_BYTES].decode("utf-8", errors="replace")
    except OSError:
        return ""


# ------------------------------------------------------------------------------------ manifests


def _python_manifest(root: Path, rel: str, cg: CodeGraph, modules: dict[str, list[str]]) -> list[LaunchPoint]:
    text = _read(root, rel)
    sections: list[tuple[str, str, dict[str, str]]] = []  # (kind, label, name -> "module:attr")
    if rel.endswith("pyproject.toml"):
        try:
            data = tomllib.loads(text)
        except tomllib.TOMLDecodeError:
            return []
        project = data.get("project", {}) if isinstance(data.get("project"), dict) else {}
        poetry = data.get("tool", {}).get("poetry", {}) if isinstance(data.get("tool"), dict) and isinstance(data["tool"].get("poetry"), dict) else {}
        for key in ("scripts", "gui-scripts"):
            if isinstance(project.get(key), dict):
                sections.append(("console_script", f"[project.{key}]", project[key]))
        if isinstance(poetry.get("scripts"), dict):
            sections.append(("console_script", "[tool.poetry.scripts]", poetry["scripts"]))
        groups = project.get("entry-points", {}) if isinstance(project.get("entry-points"), dict) else {}
        for group, entries in groups.items():
            if isinstance(entries, dict):
                sections.append(("plugin_entry", f"[project.entry-points.{group}]", entries))
        plugins = poetry.get("plugins", {}) if isinstance(poetry.get("plugins"), dict) else {}
        for group, entries in plugins.items():
            if isinstance(entries, dict):
                sections.append(("plugin_entry", f"[tool.poetry.plugins.{group}]", entries))
    elif rel.endswith("setup.cfg"):
        parser = ConfigParser(interpolation=None)
        try:
            parser.read_string(text)
        except ConfigError:
            return []
        raw = parser.get("options.entry_points", "console_scripts", fallback="") if parser.has_section("options.entry_points") else ""
        scripts = {k.strip(): v.strip() for k, _, v in (line.partition("=") for line in raw.splitlines() if "=" in line)}
        if scripts:
            sections.append(("console_script", "console_scripts in setup.cfg", scripts))
    out: list[LaunchPoint] = []
    for kind, label, entries in sections:
        for name, target in entries.items():
            m = _TARGET.match(str(target))
            fid = _find_function(cg, modules, m.group(1), m.group(2)) if m else None
            if fid is None:
                continue
            line, start, end = _line_of(text, str(target))
            out.append(LaunchPoint(fid, kind, f"{label}: {name} = {target}", rel, line, start, end, 0.95))
    return out


def _package_json(root: Path, rel: str, cg: CodeGraph) -> list[LaunchPoint]:
    try:
        data = json.loads(_read(root, rel))
    except ValueError:
        return []
    bin_field = data.get("bin") if isinstance(data, dict) else None
    paths = {"": bin_field} if isinstance(bin_field, str) else (bin_field if isinstance(bin_field, dict) else {})
    base = PurePosixPath(rel).parent
    text = _read(root, rel)
    out: list[LaunchPoint] = []
    for name, path in paths.items():
        if not isinstance(path, str):
            continue
        file = (base / path.removeprefix("./")).as_posix().removeprefix("./")
        if f"{file}::<module>" in cg.definitions:
            line, start, end = _line_of(text, path)
            out.append(LaunchPoint(f"{file}::<module>", "bin", f'package.json bin: {name or "(package name)"} = {path}', rel, line, start, end, 0.95))
    return out


# --------------------------------------------------------------------------------- main guards


def _is_main_guard(pf: ParsedFile, condition: str) -> bool:
    squashed = "".join(condition.split()).replace("'", '"')
    if pf.language in JS_FAMILY:
        return "require.main===module" in squashed or "module===require.main" in squashed
    return squashed in ('__name__=="__main__"', '"__main__"==__name__')


def _main_points(cg: CodeGraph) -> list[LaunchPoint]:
    out: list[LaunchPoint] = []
    for file, pf in sorted(cg.parsed.items()):
        module = f"{file}::<module>"
        if module not in cg.definitions or is_test_path(file):
            continue
        if PurePosixPath(file).name == "__main__.py":
            out.append(LaunchPoint(module, "module_main", "__main__.py runs under `python -m`", file, 1, 0, 0, 0.9))
        for node in pf.root.children:
            cond = node.child_by_field_name("condition") if node.type == "if_statement" else None
            if cond is None or not _is_main_guard(pf, pf.text(cond)):
                continue
            line = node.start_point[0] + 1
            out.append(LaunchPoint(module, "main_guard", "runs when the file is run as a program (main guard)", file, line, node.start_byte, node.end_byte, 0.9))
            for s in cg.sites:
                if s.file == file and s.caller == module and node.start_byte <= s.start_byte and s.end_byte <= node.end_byte and not s.decorator:
                    for target in cg.site_targets.get(s.key, ()):
                        d = cg.definitions.get(target)
                        if d is not None and d.kind == "function":
                            out.append(LaunchPoint(d.id, "main_guard", "called inside the main guard", file, s.start_line, s.start_byte, s.end_byte, 0.9))
    return out


# ------------------------------------------------------------------- handed to a third-party library


def _callback_points(cg: CodeGraph, handlers: set[str]) -> list[LaunchPoint]:
    out: list[LaunchPoint] = []
    for x in cg.externals:
        if not x.package or x.package == STDLIB or x.package.startswith("stdlib"):
            continue
        for fn in x.function_args:
            d = cg.definitions.get(fn)
            if d is None or d.kind != "function" or fn in handlers or is_test_path(d.file):
                continue
            how = "decorated with" if x.via == "decorator" else "given to"
            out.append(LaunchPoint(fn, "registered" if x.via == "decorator" else "callback", f"{how} {x.symbol} ({x.package})",
                                   x.file, x.start_line, x.start_byte, x.end_byte, 0.7))  # fmt: skip
    return out


def find_launch_points(root: Path, files: list[str], cg: CodeGraph, endpoints: list[EndpointDef]) -> list[LaunchPoint]:
    """Every non-route entry point the repo shows, once per function and kind, in a stable order."""
    modules = _module_index(cg)
    handlers = {ep.handler_id or f"{ep.file}::{ep.handler}" for ep in endpoints}
    points: list[LaunchPoint] = []
    for rel in sorted(files):
        name = PurePosixPath(rel).name
        if name in ("pyproject.toml", "setup.cfg"):
            points += _python_manifest(root, rel, cg, modules)
        elif name == "package.json" and "node_modules" not in PurePosixPath(rel).parts:
            points += _package_json(root, rel, cg)
    points += _main_points(cg)
    points += _callback_points(cg, handlers)
    seen: set[tuple[str, str, str]] = set()
    unique: list[LaunchPoint] = []
    for p in sorted(points, key=lambda p: (p.function, p.kind, p.via, p.file, p.line)):
        if (p.function, p.kind, p.via) not in seen:
            seen.add((p.function, p.kind, p.via))
            unique.append(p)
    return unique


def launch_functions(points: list[LaunchPoint]) -> set[str]:
    return {p.function for p in points}


__all__ = ["LaunchPoint", "find_launch_points", "launch_functions"]
