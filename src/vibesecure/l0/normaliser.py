"""Merge all L0 findings into one deduplicated list.

Two findings are the same problem when:
  1. they share a stable id (the same tool saw it twice, e.g. Gitleaks in the tree and in history),
  2. or they have the same non-empty category, the same file and overlapping line ranges, and
     come from different tools (e.g. two secret detectors on one line),
  3. or they name the same package and version and share an advisory ID or alias.
Severity is reconciled as "highest wins", and every tool's own report stays in `sources`.
"""

from collections.abc import Iterable

from pydantic import JsonValue

from vibesecure.schema.finding import SEVERITY_RANK, Finding, FindingSource

_OR_KEYS = ("in_history", "in_working_tree")


def _advisories(f: Finding) -> set[str]:
    ids = f.attrs.get("advisory_ids", [])
    aliases = f.attrs.get("aliases", [])
    out: set[str] = set()
    for value in (ids, aliases):
        if isinstance(value, list):
            out |= {str(v) for v in value}
    return out


def _same_problem(a: Finding, b: Finding) -> bool:
    if a.id == b.id:
        return True
    if (
        a.category
        and a.category == b.category
        and a.evidence.file == b.evidence.file
        and a.evidence.span is not None
        and b.evidence.span is not None
        and a.evidence.span.node_type != "file_level"
        and b.evidence.span.node_type != "file_level"
        and {s.tool for s in a.sources}.isdisjoint({s.tool for s in b.sources})
        and a.evidence.start_line <= b.evidence.end_line
        and b.evidence.start_line <= a.evidence.end_line
    ):
        return True
    pkg_a, pkg_b = a.attrs.get("package"), b.attrs.get("package")
    return (
        pkg_a is not None
        and pkg_a == pkg_b
        and a.attrs.get("version") == b.attrs.get("version")
        and not _advisories(a).isdisjoint(_advisories(b))
    )


DISPUTE_GAP = 2  # levels between the highest and lowest scanner rating at which a finding is marked disputed


def _merge(group: list[Finding]) -> Finding:
    primary = max(
        group,
        key=lambda f: (SEVERITY_RANK[f.severity], f.confidence),
    )
    sources: list[FindingSource] = []
    for f in group:
        for s in f.sources:
            if s not in sources:
                sources.append(s)
    attrs: dict[str, JsonValue] = dict(primary.attrs)
    for f in group:
        for key in _OR_KEYS:
            if f.attrs.get(key):
                attrs[key] = True
        if attrs.get("commit") is None and f.attrs.get("commit"):
            attrs["commit"] = f.attrs["commit"]
    ranks = [SEVERITY_RANK[s.severity] for s in sources]
    if len(ranks) > 1 and max(ranks) - min(ranks) >= DISPUTE_GAP:
        attrs["disputed"] = True  # the scanners differ by two levels or more: the highest wins, and the finding says it was contested
    return primary.model_copy(
        update={
            "severity": max((f.severity for f in group), key=lambda s: SEVERITY_RANK[s]),
            "confidence": max(f.confidence for f in group),
            "sources": sources,
            "attrs": attrs,
        }
    )


def normalise(findings: Iterable[Finding]) -> list[Finding]:
    groups: list[list[Finding]] = []
    for finding in findings:
        for group in groups:
            if any(_same_problem(finding, member) for member in group):
                group.append(finding)
                break
        else:
            groups.append([finding])
    merged = [_merge(g) for g in groups]
    return sorted(
        merged,
        key=lambda f: (-SEVERITY_RANK[f.severity], f.evidence.file, f.evidence.start_line, f.id),
    )
