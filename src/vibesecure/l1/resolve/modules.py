"""Python module names for repo files, worked out from paths and the repo's own imports.

mypy needs each file's module name. Walking up while a folder has `__init__.py` gives it for
ordinary packages, but not for namespace packages or `src/` layouts. So for each folder, every
ancestor is a candidate root, and the root that makes the most of the repo's absolute imports
point at files in that folder wins; the `__init__.py` walk breaks ties. Nothing is imported.
"""

from collections import defaultdict
from collections.abc import Iterable
from pathlib import PurePosixPath

from vibesecure.l1.imports import RawImport


def _crawl_root(folder: PurePosixPath, packages: set[str]) -> PurePosixPath:
    root = folder
    while root.as_posix() in packages and root != PurePosixPath("."):
        root = root.parent
    return root


def _module(file: str, root: PurePosixPath) -> str | None:
    rel = PurePosixPath(file).relative_to(root) if root != PurePosixPath(".") else PurePosixPath(file)
    parts = list(rel.with_suffix("").parts)
    if parts and parts[-1] == "__init__":
        parts = parts[:-1]
    if not parts or not all(p.isidentifier() for p in parts):
        return None
    return ".".join(parts)


def python_modules(files: Iterable[str], imports: Iterable[RawImport]) -> dict[str, str]:
    """{file: module name} for every .py file. Files that cannot be imported (a dash in a folder
    name, a script named `my-tool.py`) get a private name, so mypy still analyses them."""
    py = sorted(f for f in files if f.endswith(".py"))
    packages = {PurePosixPath(f).parent.as_posix() for f in py if PurePosixPath(f).name == "__init__.py"}
    wanted: set[str] = set()
    imported_by: dict[str, set[str]] = defaultdict(set)  # file -> absolute names it imports
    for imp in imports:
        if imp.language != "python" or imp.relative or not imp.specifier or imp.form == "dynamic":
            continue
        named = {imp.specifier} | ({f"{imp.specifier}.{imp.imported_name}"} if imp.imported_name and imp.form == "member" else set())
        wanted |= named
        imported_by[imp.file] |= named
    prefixes = {".".join(w.split(".")[:i]) for w in wanted for i in range(1, w.count(".") + 2)}

    by_folder: dict[PurePosixPath, list[str]] = defaultdict(list)
    for f in py:
        by_folder[PurePosixPath(f).parent].append(f)

    out: dict[str, str] = {}
    for folder, members in sorted(by_folder.items()):
        default = _crawl_root(folder, packages)
        candidates = [folder, *folder.parents] if folder != PurePosixPath(".") else [folder]
        best = (-1, 1, default)
        for root in candidates:
            names = [_module(f, root) for f in members]
            if any(n is None for n in names):
                continue
            hits = sum(1 for n in names if n in prefixes)
            rank = (hits, 1 if root == default else 0, root)
            if rank[:2] > best[:2]:
                best = rank
        root = best[2]
        for f in members:
            name = _module(f, root)
            out[f] = name if name is not None else _private(f)
    # Two files with one name can only be analysed in separate builds, and each build loads the
    # standard library again. When nothing imports that name (four `run_eval.py` scripts in
    # folders without `__init__.py`), all but one get a private name and share the main build.
    # Not when the file itself imports a name that two files share: its imports resolve within
    # its build, so it must stay with its own copy. A package's `__init__.py` keeps its name:
    # its relative imports depend on it.
    by_name: dict[str, list[str]] = defaultdict(list)
    for f, name in out.items():
        by_name[name].append(f)
    shared = {name for name, same in by_name.items() if len(same) > 1}
    for name in sorted(shared):
        same = by_name[name]
        if name in prefixes:
            continue
        same.sort(key=lambda f: (PurePosixPath(f).name != "__init__.py", f))
        for f in same[1:]:
            needs = {".".join(n.split(".")[:i]) for n in imported_by.get(f, ()) for i in range(1, n.count(".") + 2)}
            if PurePosixPath(f).name != "__init__.py" and not needs & shared:
                out[f] = _private(f)
    return out


def _private(file: str) -> str:
    return "_vs_script_" + "".join(c if c.isalnum() else "_" for c in file)


def partition(modules: dict[str, str]) -> list[list[str]]:
    """Group files into builds in which no module name repeats (two apps in one monorepo that
    both have an `app` package). Files that share a top-level package stay together, so their
    imports of each other still resolve."""
    groups: dict[str, list[str]] = defaultdict(list)
    for file, name in modules.items():
        groups[name.split(".")[0] + "@" + _top_folder(file, name)].append(file)
    chunks: list[list[str]] = []
    for _, files in sorted(groups.items()):
        # A group can repeat a name itself (`scratch.py` beside `scratch/__init__.py`): the
        # extra file goes into a build of its own instead of stopping mypy for everything.
        first: dict[str, str] = {}
        extras: list[list[str]] = []
        for f in sorted(files):
            if modules[f] in first:
                extras.append([f])
            else:
                first[modules[f]] = f
        chunks += [sorted(first.values()), *extras]
    builds: list[tuple[set[str], list[str]]] = []
    for chunk in chunks:
        names = {modules[f] for f in chunk}
        for taken, members in builds:
            if not taken & names:
                taken |= names
                members += chunk
                break
        else:
            builds.append((set(names), list(chunk)))
    return [sorted(members) for _, members in builds]


def _top_folder(file: str, module: str) -> str:
    # The folder that holds the top-level package: two `app` packages in different folders are
    # different groups.
    depth = module.count(".") + (1 if PurePosixPath(file).name == "__init__.py" else 0)
    parent = PurePosixPath(file).parent
    for _ in range(depth):
        parent = parent.parent
    return parent.as_posix()
