"""Components: the separate apps, services and packages a repository holds.

A component is a folder with a project manifest of its own (package.json, pyproject.toml, setup.py,
setup.cfg, Pipfile or requirements*.txt). Every file belongs to the deepest component folder that
contains it; files outside all of them belong to the repository root ("."). Third-party and
generated folders (node_modules, .venv, dist...) are never components.

The kind comes from the folder's own name, a convention and not a list of tools: `docs`, `website`
and the like are documentation sites, `examples` and `demo` are examples, `tests` are tests, and
anything else is an app. That keeps a repository's documentation site apart from its product.
"""

import json
import re
import tomllib
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath

from vibesecure.l0.coverage import classify, package_bin_files

MANIFESTS = ("package.json", "pyproject.toml", "setup.py", "setup.cfg", "pipfile")
KINDS = {
    "docs": ("docs", "doc", "documentation", "website", "site", "www"),
    "example": ("examples", "example", "samples", "sample", "demo", "demos", "playground", "cookbook"),
    "test": ("tests", "test", "e2e", "__tests__", "testing"),
}  # fmt: skip
LANGUAGES = {"python": "python", "typescript": "typescript", "javascript": "javascript"}


@dataclass
class Component:
    root: str  # "." for the repository root, else the folder ("docs", "services/api")
    kind: str  # app, docs, example, test
    name: str = ""  # from the manifest, when it names the project
    manifests: list[str] = field(default_factory=list)
    languages: list[str] = field(default_factory=list)
    files: int = 0

    @property
    def id(self) -> str:
        return f"component:{self.root}"


def _is_manifest(path: str) -> bool:
    name = PurePosixPath(path).name.lower()
    return name in MANIFESTS or (name.startswith("requirements") and name.endswith(".txt"))


def _kind(root: str) -> str:
    if root == ".":
        return "app"
    parts = [p.lower() for p in PurePosixPath(root).parts]
    for kind, words in KINDS.items():
        if any(p in words for p in parts):
            return kind
    return "app"


def _manifest_name(root: Path, manifest: str) -> str:
    try:
        text = (root / manifest).read_text(encoding="utf-8", errors="replace")[:500_000]
        base = PurePosixPath(manifest).name.lower()
        if base == "package.json":
            name = json.loads(text).get("name")
            return name if isinstance(name, str) else ""
        if base == "pyproject.toml":
            data = tomllib.loads(text)
            name = data.get("project", {}).get("name") or data.get("tool", {}).get("poetry", {}).get("name")
            return name if isinstance(name, str) else ""
        m = re.search(r"name\s*=\s*['\"]([^'\"]+)['\"]", text) if base in ("setup.py", "setup.cfg") else None
        return m.group(1) if m else ""
    except (OSError, ValueError, AttributeError):
        return ""


def find_components(root: Path, files: list[str]) -> list[Component]:
    roots: dict[str, Component] = {".": Component(root=".", kind="app")}
    kept = package_bin_files(root, files)
    for f in files:
        if not _is_manifest(f) or classify(f)[0] == "vendored":
            continue
        folder = str(PurePosixPath(f).parent)
        comp = roots.setdefault(folder, Component(root=folder, kind=_kind(folder)))
        comp.manifests.append(f)
        if not comp.name:
            comp.name = _manifest_name(root, f)
    order = ordered_roots(list(roots.values()))
    langs: dict[str, set[str]] = {r: set() for r in roots}
    for f in files:
        kind, language = classify(f, kept)
        if kind == "vendored":
            continue
        owner = component_of(f, order)
        roots[owner].files += 1
        if language in LANGUAGES:
            langs[owner].add(LANGUAGES[language])
    for r, comp in roots.items():
        comp.languages = sorted(langs[r])
        comp.manifests.sort()
    return [roots[r] for r in sorted(roots)]


def component_of(path: str, roots_deepest_first: list[str]) -> str:
    """The deepest component folder containing `path`; `roots_deepest_first` from `ordered_roots`."""
    for r in roots_deepest_first:
        if r != "." and (path == r or path.startswith(r + "/")):
            return r
    return "."


def ordered_roots(components: list[Component]) -> list[str]:
    return sorted((c.root for c in components), key=lambda r: (-len(PurePosixPath(r).parts) if r != "." else 0, r))


__all__ = ["Component", "component_of", "find_components", "ordered_roots"]
