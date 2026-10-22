"""Helpers shared by the per-tool parsers."""

from pathlib import Path
from typing import NamedTuple

from pydantic import JsonValue

from vibesecure.schema.evidence import Evidence, SyntaxSpan
from vibesecure.schema.finding import (
    Finding,
    FindingSource,
    FixType,
    Layer,
    Severity,
    stable_finding_id,
)

# Provisional confidence per kind of evidence. Tools do not report calibrated confidence, so these
# are fixed constants until the benchmark suite can measure them.
CONFIDENCE_TAINT = 0.8
CONFIDENCE_PATTERN = 0.6
CONFIDENCE_SECRET = 0.7
CONFIDENCE_ADVISORY = 0.95


class Parsed(NamedTuple):
    findings: list["Finding"]
    scanned_files: list[str]
    warnings: list[str]


class ToolOutputError(RuntimeError):
    """The tool's output was not in the shape we recorded and parse."""


def rel_path(path: str, root: str) -> str:
    """Repo-relative, forward-slash path. Tools report absolute, relative or backslashed paths."""
    p = path.replace("\\", "/")
    r = root.replace("\\", "/").rstrip("/")
    if r and p.casefold().startswith(r.casefold() + "/"):
        p = p[len(r) + 1 :]
    while p.startswith("./"):
        p = p[2:]
    return p


def build_finding(
    *,
    check_id: str,
    tool: str,
    rule_id: str,
    severity: Severity,
    confidence: float,
    title: str,
    message: str,
    evidence: Evidence,
    node_ids: list[str],
    fix_type: FixType,
    category: str | None = None,
    cwe: list[str] | None = None,
    attrs: dict[str, JsonValue] | None = None,
) -> Finding:
    return Finding(
        id=stable_finding_id(check_id, evidence.file, node_ids),
        check_id=check_id,
        layer=Layer.L0,
        severity=severity,
        confidence=confidence,
        title=title,
        message=message,
        source_tool=tool,
        evidence=evidence,
        node_ids=node_ids,
        fix_type=fix_type,
        sources=[FindingSource(tool=tool, rule_id=rule_id, severity=severity)],
        category=category,
        cwe=cwe or [],
        attrs=attrs or {},
    )


def line_span(root: Path, file: str, start_line: int, end_line: int) -> SyntaxSpan:
    """Exact byte range of whole lines, read from the (read-only) target file.

    For tools that report lines but no offsets. Falls back to a file-level span when the file
    cannot be read or the lines do not exist, rather than inventing offsets.
    """
    try:
        data = (root / file).read_bytes()
    except OSError:
        return SyntaxSpan(node_type="file_level", start_byte=0, end_byte=0)
    starts = [0] + [i + 1 for i, b in enumerate(data) if b == 0x0A]
    if start_line < 1 or end_line > len(starts) or end_line < start_line:
        return SyntaxSpan(node_type="file_level", start_byte=0, end_byte=0)
    end = starts[end_line] - 1 if end_line < len(starts) else len(data)
    return SyntaxSpan(node_type="line_range", start_byte=starts[start_line - 1], end_byte=end)
