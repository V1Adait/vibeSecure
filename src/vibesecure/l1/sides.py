"""Which TypeScript/JavaScript code runs in the user's browser and which on a server.

Code that ships to the browser is readable by anyone: a key it reads is public, and a database it
queries is protected only by the database's own rules (Supabase row-level security). The L2 checks
need to know which side each call is on.

Starting points, all from the repo's own files and the data in conventions/sides.yaml:

- a file's directive (`"use client"`, `"use server"`) or a marker import (`import "server-only"`)
- scripts an .html file loads (a Vite or static site's `index.html`, a page under `public/`)
- a browser extension's manifest.json: background, content scripts and extension pages
- framework layout (Next.js `app/` is server unless a file says "use client"; `pages/` is both)
- files that register routes, and files importing a Node built-in no browser has (`fs`, ...)

Each side then spreads along the repo's own imports (not type-only ones): whatever a browser file
imports ships in the bundle. A file reached from both is "both" (a shared `lib/supabase.ts`).
Directives and marker imports are boundaries: a "use server" file imported by browser code gives
the browser a stub, not its code. Files no starting point reaches have no side; that is reported,
not guessed.
"""

import json
from collections import deque
from dataclasses import dataclass, field
from html.parser import HTMLParser
from importlib import resources
from pathlib import Path, PurePosixPath
from typing import Any

import yaml

from vibesecure.l1.config import EnvVar
from vibesecure.l1.endpoints import EndpointDef
from vibesecure.l1.inventory import Inventory
from vibesecure.l1.parse import JS_FAMILY, ParsedFile
from vibesecure.l1.resolve.callgraph import CodeGraph

BROWSER, SERVER, BOTH = "browser", "server", "both"
MAX_PAGE_BYTES = 512_000


@dataclass(frozen=True)
class FileSide:
    side: str  # browser, server or both
    browser_reason: str | None  # why it runs in the browser: a starting point, or "imported by <file>"
    server_reason: str | None


@dataclass(frozen=True)
class BrowserCall:
    """A library call made from code that runs in the browser."""

    caller: str
    package: str
    symbol: str
    file: str
    line: int


@dataclass
class SideResult:
    files: dict[str, FileSide] = field(default_factory=dict)
    unknown: list[str] = field(default_factory=list)  # TS/JS files no starting point reaches
    browser_entries: list[str] = field(default_factory=list)
    public_prefixes: list[str] = field(default_factory=list)  # enabled for this repo
    browser_calls: list[BrowserCall] = field(default_factory=list)
    frameworks: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    def side(self, file: str) -> str | None:
        fs = self.files.get(file)
        return fs.side if fs is not None else None

    def in_browser(self, file: str) -> bool:
        return self.side(file) in (BROWSER, BOTH)

    def public_prefix(self, name: str) -> str | None:
        return next((p for p in self.public_prefixes if name.startswith(p)), None)

    def env_attrs(self, var: EnvVar) -> dict[str, Any]:
        """What the Credential node of an env var gets: whether browser code reads it, and whether
        the framework copies it into the bundle by its name."""
        readers = [f for f in var.read_in if self.in_browser(f)]
        prefix = self.public_prefix(var.name)
        return {"public_prefix": prefix, "browser_read_in": readers[:20], "exposed_to_browser": bool(prefix and readers)}

    def summary(self) -> str:
        if not self.files:
            return "no TS/JS code placed"
        counts = {s: sum(1 for f in self.files.values() if f.side == s) for s in (BROWSER, SERVER, BOTH)}
        text = f"{counts[BROWSER]} browser, {counts[SERVER]} server, {counts[BOTH]} both"
        return text + (f", {len(self.unknown)} not reached from any entry" if self.unknown else "")


def _load() -> dict[str, Any]:
    text = resources.files("vibesecure.l1.conventions").joinpath("sides.yaml").read_text(encoding="utf-8")
    data = yaml.safe_load(text)
    return data if isinstance(data, dict) else {}


def directive(pf: ParsedFile) -> str | None:
    """The file's directive prologue (`"use client"`), if its first statement is one."""
    first = next((c for c in pf.root.named_children if c.type != "comment"), None)
    if first is None or first.type != "expression_statement":
        return None
    inner = first.named_children[0] if first.named_children else None
    if inner is None or inner.type != "string":
        return None
    return pf.text(inner).strip("'\"`")


class _Scripts(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.src: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag == "script":
            src = dict(attrs).get("src")
            if src:
                self.src.append(src)


def _page_scripts(root: Path, page: str) -> list[str]:
    try:
        data = (root / page).read_bytes()[:MAX_PAGE_BYTES]
    except OSError:
        return []
    parser = _Scripts()
    try:
        parser.feed(data.decode("utf-8", errors="replace"))
    except (ValueError, AssertionError):  # malformed markup: keep what was read
        pass
    return parser.src


def _local(page: str, src: str, files: set[str]) -> str | None:
    """The repo file a script reference names: relative to the page, or for `/x.js` relative to the
    page's folder or a folder above it (a site's root is often the page's folder: `public/`)."""
    src = src.split("?", 1)[0].split("#", 1)[0]
    if not src or "://" in src or src.startswith(("//", "data:")):
        return None  # a CDN script: not in the repo
    base = PurePosixPath(page).parent
    if not src.startswith("/"):
        return _normal(str(base / src), files)
    for folder in [base, *base.parents]:
        found = _normal(str(folder / src.lstrip("/")), files)
        if found:
            return found
    return None


def _normal(path: str, files: set[str]) -> str | None:
    parts: list[str] = []
    for p in PurePosixPath(path).parts:
        if p == "..":
            if not parts:
                return None
            parts.pop()
        elif p not in (".", ""):
            parts.append(p)
    joined = "/".join(parts)
    return joined if joined in files else None


def _manifest_pages(root: Path, manifest: str) -> list[tuple[str, str]] | None:
    """(path, what it is) for a browser extension's scripts and pages; None if not an extension."""
    try:
        data = json.loads((root / manifest).read_text(encoding="utf-8", errors="replace"))
    except (OSError, ValueError):
        return None
    if not isinstance(data, dict) or "manifest_version" not in data:
        return None
    out: list[tuple[str, str]] = []
    background = data.get("background")
    if isinstance(background, dict):
        for key in ("service_worker", "page"):
            if isinstance(background.get(key), str):
                out.append((background[key], "extension background"))
        for s in background.get("scripts", []) if isinstance(background.get("scripts"), list) else []:
            if isinstance(s, str):
                out.append((s, "extension background"))
    for cs in data.get("content_scripts", []) if isinstance(data.get("content_scripts"), list) else []:
        for s in cs.get("js", []) if isinstance(cs, dict) and isinstance(cs.get("js"), list) else []:
            if isinstance(s, str):
                out.append((s, "extension content script"))
    for key in ("action", "browser_action", "page_action"):
        if isinstance(data.get(key), dict) and isinstance(data[key].get("default_popup"), str):
            out.append((data[key]["default_popup"], "extension popup"))
    for key, what in (("options_page", "extension options page"), ("devtools_page", "extension devtools page")):
        if isinstance(data.get(key), str):
            out.append((data[key], what))
    for key in ("options_ui", "side_panel"):
        page = data.get(key)
        if isinstance(page, dict):
            value = page.get("page") or page.get("default_path")
            if isinstance(value, str):
                out.append((value, f"extension {key.replace('_', ' ')}"))
    return out


def _enabled(spec: dict[str, Any], present: set[str], files: list[str]) -> bool:
    enabled = spec.get("enabled_by", {})
    return bool(set(enabled.get("packages", [])) & present
                or any(f.startswith(folder + "/") for folder in enabled.get("folders", []) for f in files))  # fmt: skip


def build_sides(
    root: Path,
    files: list[str],
    cg: CodeGraph | None,
    inventory: Inventory,
    endpoints: list[EndpointDef],
) -> SideResult:
    res = SideResult()
    if cg is None or cg.js_names is None:
        return res
    conv = _load()
    js_files = sorted(f for f in cg.structures if cg.parsed[f].language in JS_FAMILY)
    js_set = set(js_files)
    all_files = set(files)
    present = {p.key for p in inventory.packages}
    res.public_prefixes = [str(p["prefix"]) for p in conv.get("public_env", []) if _enabled(p, present, files)]

    # Starting points: file -> {side: reason}. A boundary file keeps only its own side.
    seeds: dict[str, dict[str, str]] = {}
    boundary: dict[str, str] = {}

    def seed(file: str, side: str, reason: str) -> None:
        if file in js_set:
            sides = [BROWSER, SERVER] if side == BOTH else [side]
            for s in sides:
                seeds.setdefault(file, {}).setdefault(s, reason)

    directives: dict[str, str] = conv.get("directives", {})
    for file in js_files:
        d = directive(cg.parsed[file])
        if d in directives:
            seed(file, directives[d], f'"{d}"')
            boundary[file] = directives[d]
    markers: dict[str, str] = conv.get("marker_imports", {})
    builtins = set(conv.get("server_builtins", []))
    for r in inventory.imports:
        imp = r.imp
        if imp.file not in js_set:
            continue
        spec = imp.specifier.removeprefix("node:")
        if imp.specifier in markers and imp.file not in boundary:
            seed(imp.file, markers[imp.specifier], f'imports "{imp.specifier}"')
            boundary[imp.file] = markers[imp.specifier]
        elif r.origin == "stdlib" and spec.split("/", 1)[0] in builtins and not imp.type_only:
            seed(imp.file, SERVER, f"imports node:{spec}")

    # Pages and extension manifests: the scripts they load run in the browser.
    pages: list[tuple[str, str]] = [(f, "script of " + f) for f in files if f.endswith((".html", ".htm"))]
    for f in files:
        if PurePosixPath(f).name == "manifest.json":
            listed = _manifest_pages(root, f)
            if listed is None:
                continue
            res.frameworks.append(f"browser extension ({f})")
            base = PurePosixPath(f).parent
            for listed_path, what in listed:
                target = _normal(str(base / listed_path), all_files)
                if target is None:
                    continue
                if target.endswith((".html", ".htm")):
                    pages.append((target, f"{what} {target}"))
                else:
                    seed(target, BROWSER, what)
    for page, reason in pages:
        for src in _page_scripts(root, page):
            target = _local(page, src, all_files)
            if target is not None:
                seed(target, BROWSER, reason)

    for entry in conv.get("entries", []):
        if not _enabled(entry, present, files):
            continue
        name = str(entry.get("framework"))
        if name not in res.frameworks:
            res.frameworks.append(name)
        for file in js_files:
            path = PurePosixPath(file)
            if file in boundary or not any(path.full_match(p) for p in entry.get("files", [])):
                continue
            if any(path.full_match(p) for p in entry.get("except", [])):
                continue
            seed(file, str(entry["side"]), f"{name} layout")
    for ep in endpoints:
        if ep.file in js_set and ep.file not in boundary:
            seed(ep.file, SERVER, f"registers {ep.method} {ep.path}")
    res.browser_entries = sorted(f for f, s in seeds.items() if BROWSER in s)

    # Spread along the repo's own imports.
    imports: dict[str, set[str]] = {}
    for r in inventory.imports:
        imp = r.imp
        if r.origin != "in_repo" or imp.type_only or imp.file not in js_set or not imp.specifier:
            continue
        target = cg.js_names.target_file(imp.file, imp.specifier)
        if target is not None and target != imp.file:
            imports.setdefault(imp.file, set()).add(target)
    reached: dict[str, dict[str, str]] = {f: dict(s) for f, s in seeds.items()}
    for side in (BROWSER, SERVER):
        queue = deque(sorted(f for f, s in seeds.items() if side in s))
        while queue:
            file = queue.popleft()
            for target in sorted(imports.get(file, ())):
                if side in reached.get(target, {}) or boundary.get(target, side) != side:
                    continue
                reached.setdefault(target, {})[side] = f"imported by {file}"
                queue.append(target)

    for file in js_files:
        got = reached.get(file)
        if not got:
            res.unknown.append(file)
            continue
        side = BOTH if len(got) == 2 else next(iter(got))
        res.files[file] = FileSide(side, got.get(BROWSER), got.get(SERVER))

    for x in cg.externals:
        if x.package and not x.package.startswith("stdlib:") and res.in_browser(x.file):
            res.browser_calls.append(BrowserCall(x.caller, x.package, x.symbol, x.file, x.start_line))
    if js_files and not res.files:
        res.notes.append("no browser or server entry point recognised in TS/JS code")
    return res
