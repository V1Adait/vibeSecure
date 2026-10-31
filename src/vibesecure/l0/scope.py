"""What is "in scope" for a scan's headline: one definition shared by the report, the verdict, the counts and the graph.

A finding about the project's documentation site, or about a package that only the project's own development tools use,
is kept in full (report.json lists it, with its severity) but is not counted in the headline: it is shown as "N hidden:
docs and dev". Nothing is deleted. A package counts as dev-only by the rule in l1/dependencies.py (in every lockfile, only
dev dependencies lead to it); a documentation site is any folder named like the ones below.
"""

import re
from collections import Counter
from collections.abc import Iterable, Mapping
from pathlib import PurePosixPath

from vibesecure.schema.finding import Finding, Severity

DOCS, DEV = "docs", "dev"
DOC_DIRS = {"docs", "docs-site", "docs_src", "documentation", "website", "site", "www"}
SEVERITY_ORDER = (Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO)
_ECOSYSTEMS = {"pypi": "pypi", "npm": "npm"}


def path_scope(path: str) -> str | None:
    """"docs" when the file sits in a documentation-site folder, otherwise None."""
    parts = [p.casefold() for p in PurePosixPath(path.replace("\\", "/")).parts[:-1]]
    return DOCS if DOC_DIRS.intersection(parts) else None


def package_scope(lockfiles: Iterable[str], dev: bool) -> str | None:
    """"docs" when every lockfile the package is locked in is in a docs folder, "dev" when only dev tools use it."""
    locks = list(lockfiles)
    if locks and all(path_scope(p) for p in locks):
        return DOCS
    return DEV if dev else None


def finding_scope(finding: Finding, packages: Mapping[str, tuple[list[str], bool]]) -> str | None:
    """The scope of one finding. `packages`: package key ("pypi:black") -> (lockfiles, dev-only), from the dependency facts."""
    by_path = path_scope(finding.evidence.file)
    if by_path:
        return by_path
    name, eco = finding.attrs.get("package"), str(finding.attrs.get("ecosystem") or "").casefold()
    if isinstance(name, str) and eco in _ECOSYSTEMS:
        key = f"{_ECOSYSTEMS[eco]}:{re.sub(r'[-_.]+', '-', name).lower() if eco == 'pypi' else name}"
        if key in packages:
            lockfiles, dev = packages[key]
            return package_scope(lockfiles, dev)
    return None


def split_scope(findings: Iterable[Finding], packages: Mapping[str, tuple[list[str], bool]]) -> tuple[list[Finding], list[Finding]]:
    """(in scope, hidden). A hidden finding keeps everything and gains attrs.scope."""
    kept: list[Finding] = []
    hidden: list[Finding] = []
    for f in findings:
        scope = finding_scope(f, packages)
        if scope:
            hidden.append(f.model_copy(update={"attrs": {**f.attrs, "scope": scope}}))
        else:
            kept.append(f)
    return kept, hidden


def hidden_note(hidden: Iterable[Finding]) -> str:
    """"3 hidden: docs and dev (2 critical, 1 high)", or an empty string."""
    items = list(hidden)
    if not items:
        return ""
    counts = Counter(f.severity for f in items)
    parts = ", ".join(f"{counts[s]} {s.value}" for s in SEVERITY_ORDER if counts[s])
    return f"{len(items)} hidden: docs and dev ({parts})"
