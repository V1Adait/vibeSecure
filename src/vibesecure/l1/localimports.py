"""Which repo file each in-repo import points at: the file -> file edges of the map.

Python: a relative import is resolved from the importing file's folder; an absolute one by the
longest module path that ends a file's path (`app.core.db` -> `src/app/core/db.py`), preferring the
file nearest the importer. TypeScript/JavaScript: relative paths with the usual extensions and
`index` files, plus the `paths` aliases and `baseUrl` of tsconfig/jsconfig files. Only names are
compared; nothing is imported or run. An import that matches no file is simply not an edge.
"""

import json
from collections import defaultdict
from pathlib import Path, PurePosixPath

from vibesecure.l1.imports import RawImport
from vibesecure.l1.inventory import Inventory, _strip_json_comments
from vibesecure.l1.parse import JS_FAMILY

JS_SUFFIXES = (".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".mts", ".cts")
PY_SUFFIXES = (".py", ".pyi")


def _norm(path: str) -> str:
    parts: list[str] = []
    for part in path.split("/"):
        if part in ("", "."):
            continue
        if part == "..":
            if parts:
                parts.pop()
            continue
        parts.append(part)
    return "/".join(parts)


class _Python:
    def __init__(self, files: set[str]) -> None:
        self.files = files
        self.by_tail: dict[str, list[str]] = defaultdict(list)  # "core.db" -> files whose module path ends with it
        for rel in sorted(files):
            if not rel.endswith(PY_SUFFIXES):
                continue
            parts = list(PurePosixPath(rel).with_suffix("").parts)
            if parts[-1] == "__init__":
                parts.pop()
            for i in range(len(parts)):
                self.by_tail[".".join(parts[i:])].append(rel)

    def _file(self, base: str) -> str | None:
        for candidate in (f"{base}.py", f"{base}/__init__.py", f"{base}.pyi"):
            if candidate in self.files:
                return candidate
        return None

    def _nearest(self, importer: str, candidates: list[str]) -> str | None:
        if not candidates:
            return None
        here = PurePosixPath(importer).parts

        def shared(rel: str) -> int:
            n = 0
            for a, b in zip(here, PurePosixPath(rel).parts):
                if a != b:
                    break
                n += 1
            return n

        return max(candidates, key=lambda rel: (shared(rel), -len(rel), rel))

    def resolve(self, imp: RawImport) -> str | None:
        if imp.relative:
            dots = len(imp.specifier) - len(imp.specifier.lstrip("."))
            folder = PurePosixPath(imp.file).parent
            for _ in range(max(0, dots - 1)):
                folder = folder.parent
            rest = imp.specifier.lstrip(".").replace(".", "/")
            base = _norm(f"{folder.as_posix()}/{rest}")
            if imp.imported_name:  # `from . import x` names a module; `from .a import f` names a function in a
                hit = self._file(_norm(f"{base}/{imp.imported_name}"))
                if hit is not None:
                    return hit
            return self._file(base) if base else None
        if not imp.specifier:
            return None
        if imp.imported_name:
            hit = self._nearest(imp.file, self.by_tail.get(f"{imp.specifier}.{imp.imported_name}", []))
            if hit is not None:
                return hit
        return self._nearest(imp.file, self.by_tail.get(imp.specifier, []))


class _JavaScript:
    def __init__(self, root: Path, files: set[str]) -> None:
        self.files = files
        self.aliases: list[tuple[str, list[str]]] = []  # (prefix as written, folders it stands for)
        self.bases: list[str] = []
        for rel in sorted(files):
            name = PurePosixPath(rel).name.lower()
            if not (name.startswith(("tsconfig", "jsconfig")) and name.endswith(".json")):
                continue
            try:
                data = json.loads(_strip_json_comments((root / rel).read_text(encoding="utf-8", errors="replace")))
            except (OSError, ValueError):
                continue
            options = data.get("compilerOptions", {}) if isinstance(data, dict) else {}
            if not isinstance(options, dict):
                continue
            here = PurePosixPath(rel).parent.as_posix()
            base = _norm(f"{here}/{options.get('baseUrl') or '.'}")
            if options.get("baseUrl"):
                self.bases.append(base)
            paths = options.get("paths")
            for key, targets in (paths.items() if isinstance(paths, dict) else ()):
                folders = [_norm(f"{base}/{str(t).rstrip('*')}") for t in targets] if isinstance(targets, list) else []
                self.aliases.append((str(key).rstrip("*"), folders))
        self.aliases.sort(key=lambda a: -len(a[0]))

    def _file(self, base: str) -> str | None:
        if base in self.files:
            return base
        stem = base
        for suffix in (".js", ".mjs", ".cjs", ".jsx"):  # `./x.js` written for `./x.ts`
            if base.endswith(suffix):
                stem = base[: -len(suffix)]
        for candidate in [*(f"{stem}{s}" for s in JS_SUFFIXES), *(f"{base}/index{s}" for s in JS_SUFFIXES)]:
            if candidate in self.files:
                return candidate
        return None

    def resolve(self, imp: RawImport) -> str | None:
        spec = imp.specifier
        if not spec:
            return None
        if spec.startswith("."):
            return self._file(_norm(f"{PurePosixPath(imp.file).parent.as_posix()}/{spec}"))
        for prefix, folders in self.aliases:
            if prefix and spec.startswith(prefix):
                for folder in folders:
                    hit = self._file(_norm(f"{folder}/{spec[len(prefix):]}"))
                    if hit is not None:
                        return hit
        for base in self.bases:
            hit = self._file(_norm(f"{base}/{spec}"))
            if hit is not None:
                return hit
        return None


def local_imports(root: Path, files: list[str], inventory: Inventory) -> dict[tuple[str, str], int]:
    """(importing file, imported file) -> how many imports connect them."""
    file_set = set(files)
    python, javascript = _Python(file_set), _JavaScript(root, file_set)
    edges: dict[tuple[str, str], int] = defaultdict(int)
    for r in inventory.imports:
        if r.origin != "in_repo":
            continue
        imp = r.imp
        target = python.resolve(imp) if imp.language == "python" else javascript.resolve(imp) if imp.language in JS_FAMILY else None
        if target is not None and target != imp.file:
            edges[(imp.file, target)] += 1
    return dict(edges)


__all__ = ["local_imports"]
