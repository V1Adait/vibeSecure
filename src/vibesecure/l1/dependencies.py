"""Dependency facts per package: direct or not, dev-only or not, which versions, and what pulls it in.

Built from the locked tree L0 read (Trivy) and the manifests. A package is dev-only when, in every
lockfile it is locked in, only the project's dev dependencies lead to it; a direct dependency with
no known scope counts as production, so nothing is wrongly ranked down. `via` is the shortest chain
from one of the project's direct dependencies to the package (`["deepeval", "aiohttp"]`), from a
production dependency when there is one: the place a fix starts.
"""

from collections import defaultdict, deque
from dataclasses import dataclass, field
from typing import Any
from pathlib import PurePosixPath

from vibesecure.l0.dependencies import DependencyFact
from vibesecure.l1.manifests import Declared

MAX_PULLED_IN_BY = 10


@dataclass
class PackageDeps:
    direct: bool = False
    dev: bool = True
    versions: list[str] = field(default_factory=list)
    lockfiles: list[str] = field(default_factory=list)
    pulled_in_by: list[str] = field(default_factory=list)
    via: list[str] = field(default_factory=list)

    def attrs(self) -> dict[str, Any]:
        return {"direct": self.direct, "dev": self.dev, "locked_versions": self.versions, "lockfiles": self.lockfiles,
                "pulled_in_by": self.pulled_in_by[:MAX_PULLED_IN_BY], "via": self.via}  # fmt: skip


def _dev_direct(lockfile: str, declared: list[Declared]) -> tuple[set[str], set[str]]:
    """(dev, prod) direct dependency names, from the manifests in the lockfile's own folder."""
    folder = str(PurePosixPath(lockfile).parent)
    dev: set[str] = set()
    prod: set[str] = set()
    for d in declared:
        if d.direct and str(PurePosixPath(d.source).parent) == folder:
            (dev if d.scope == "dev" else prod).add(d.name)
    return dev, prod - dev


def dependency_facts(facts: list[DependencyFact], declared: list[Declared], own: set[str] | None = None) -> dict[str, PackageDeps]:
    """Package key ("pypi:aiohttp") -> its dependency facts. `own`: names of the repo's own projects,
    which some lockfiles list as packages (yarn): they are roots, not dependencies.

    Which dependencies are direct comes from the manifest in the lockfile's folder when there is
    one; the lockfile reader's own view is used only without a manifest (yarn's lockfile cannot
    tell direct from indirect)."""
    own = own or set()
    by_lock: dict[str, list[DependencyFact]] = defaultdict(list)
    for f in facts:
        by_lock[f.lockfile].append(f)
    out: dict[str, PackageDeps] = {}
    pkg_via_prod: dict[str, bool] = {}  # whether a package's chain starts at a production dependency
    for lockfile in sorted(by_lock):
        rows = [f.model_copy(update={"parents": [p for p in f.parents if p not in own]}) for f in by_lock[lockfile] if f.name not in own]
        if not rows:
            continue
        children: dict[str, set[str]] = defaultdict(set)
        for f in rows:
            for parent in f.parents:
                children[parent].add(f.name)
        dev_named, prod_named = _dev_direct(lockfile, [d for d in declared if d.ecosystem == rows[0].ecosystem])
        named = dev_named | prod_named
        direct = {f.name for f in rows if f.name in named} if named else {f.name for f in rows if f.direct}
        prod_roots = direct - dev_named
        from_prod = _reach(prod_roots, children)
        parents = {f.name: f.parents for f in rows}
        for f in rows:
            key = f"{f.ecosystem}:{f.name}"
            pkg = out.setdefault(key, PackageDeps())
            pkg.direct = pkg.direct or f.name in direct
            pkg.dev = pkg.dev and f.name not in from_prod
            pkg.versions = sorted(set(pkg.versions) | {f.version})
            pkg.lockfiles = sorted(set(pkg.lockfiles) | {lockfile})
            pkg.pulled_in_by = sorted(set(pkg.pulled_in_by) | set(f.parents))
            # A chain from a production dependency says why the package ships; a dev chain only counts when there is none.
            prod_chain = _via(f.name, prod_roots, parents)
            chain, from_prod_root = (prod_chain, True) if prod_chain else (_via(f.name, direct, parents), False)
            better = (from_prod_root and not pkg_via_prod.get(key, False)) or (from_prod_root == pkg_via_prod.get(key, False) and (not pkg.via or len(chain) < len(pkg.via)))
            if chain and (not pkg.via or better):
                pkg.via = chain
                pkg_via_prod[key] = from_prod_root
    return out


def _reach(roots: set[str], children: dict[str, set[str]]) -> set[str]:
    seen, queue = set(roots), deque(sorted(roots))
    while queue:
        for child in sorted(children.get(queue.popleft(), ())):
            if child not in seen:
                seen.add(child)
                queue.append(child)
    return seen


def _via(name: str, direct: set[str], parents: dict[str, list[str]]) -> list[str]:
    """Shortest chain direct dependency -> ... -> name, walking parents upwards; [] if none is found."""
    queue: deque[list[str]] = deque([[name]])
    seen = {name}
    while queue:
        path = queue.popleft()
        if path[0] in direct:
            return path
        for parent in sorted(parents.get(path[0], [])):
            if parent not in seen:
                seen.add(parent)
                queue.append([parent, *path])
    return []


__all__ = ["PackageDeps", "dependency_facts"]
