"""SARIF 2.1.0 output, built with the sarif-pydantic models (no hand-written serialiser).

One run, one rule per scanner rule, one result per finding. Deterministic for the same scan (sorted, no timestamps).
"""

from collections.abc import Sequence
from pathlib import Path

from sarif_pydantic import (
    ArtifactLocation,
    Level,
    Location,
    Message,
    PhysicalLocation,
    Region,
    ReportingDescriptor,
    Result,
    Run,
    Sarif,
    Tool,
    ToolDriver,
)

from vibesecure.l0.scan import L0Result
from vibesecure.report.common import ordered, tool_version
from vibesecure.schema.finding import Finding, Severity

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
SARIF_FILE = "report.sarif"
FINGERPRINT_KEY = "vibesecure/stableId/v1"
LEVELS = {Severity.CRITICAL: Level.ERROR, Severity.HIGH: Level.ERROR, Severity.MEDIUM: Level.WARNING, Severity.LOW: Level.NOTE, Severity.INFO: Level.NOTE}
# GitHub code scanning reads this to sort alerts; SARIF has no "critical".
SECURITY_SEVERITY = {Severity.CRITICAL: "9.5", Severity.HIGH: "8.0", Severity.MEDIUM: "5.5", Severity.LOW: "3.0", Severity.INFO: "1.0"}


def _region(f: Finding) -> Region:
    span = f.evidence.span
    region = Region(start_line=f.evidence.start_line, end_line=f.evidence.end_line)
    if span and span.start_col is not None and span.end_col is not None:
        region.start_column, region.end_column = span.start_col, span.end_col
    if span and span.start_byte is not None and span.end_byte is not None:
        region.byte_offset, region.byte_length = span.start_byte, span.end_byte - span.start_byte
    return region


def _result(f: Finding) -> Result:
    location = Location(physical_location=PhysicalLocation(artifact_location=ArtifactLocation(uri=Path(f.evidence.file).as_posix()), region=_region(f)))
    props: dict[str, object] = {
        "layer": f.layer.value, "confidence": f.confidence, "fixType": f.fix_type.value, "needsVerification": f.needs_verification,
        "sourceTool": f.source_tool, "security-severity": SECURITY_SEVERITY[f.severity], "severity": f.severity.value,
    }  # fmt: skip
    if f.cwe:
        props["cwe"] = f.cwe
    return Result(
        rule_id=f.check_id, level=LEVELS[f.severity], message=Message(text=f.message or f.title), locations=[location],
        partial_fingerprints={FINGERPRINT_KEY: f.id}, properties=props,
    )  # fmt: skip


def build_sarif(l0: L0Result, reviewed: Sequence[Finding] = ()) -> Sarif:
    findings = ordered([*l0.project_findings, *reviewed])
    rules: dict[str, ReportingDescriptor] = {}
    for f in findings:
        rules.setdefault(f.check_id, ReportingDescriptor(id=f.check_id, name=f.check_id, short_description=Message(text=f.title)))
    ordered_rules = [rules[k] for k in sorted(rules)]
    results = [_result(f) for f in findings]
    driver = ToolDriver(name="vibesecure", version=tool_version(), information_uri="https://github.com/V1Adait/vibeSecure", rules=ordered_rules)
    return Sarif(schema_uri=SARIF_SCHEMA, runs=[Run(tool=Tool(driver=driver), results=results)])


def write_sarif(path: Path, l0: L0Result, reviewed: Sequence[Finding] = ()) -> None:
    path.write_text(build_sarif(l0, reviewed).model_dump_json(by_alias=True, exclude_none=True, indent=2) + "\n", encoding="utf-8")
