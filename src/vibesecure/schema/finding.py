"""The one finding schema used by every layer. Field names follow SARIF where they overlap."""

import hashlib
import json
from enum import StrEnum

from pydantic import JsonValue, model_validator

from vibesecure.schema.evidence import Confidence, Evidence, Frozen


class Severity(StrEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class Layer(StrEnum):
    L0 = "l0"
    L1 = "l1"
    L2 = "l2"


class FixType(StrEnum):
    MECHANICAL = "mechanical"
    GENERATED = "generated"
    GUIDANCE = "guidance"


def stable_finding_id(check_id: str, path: str, node_identities: list[str]) -> str:
    """Hash of check ID, file path and graph node identities. Never a line number.

    Node identities must themselves be line-independent; that is the extractors' job.
    """
    payload = json.dumps([check_id, path, node_identities], separators=(",", ":"))
    return hashlib.sha256(payload.encode()).hexdigest()


SEVERITY_RANK = {
    Severity.INFO: 0,
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}


class FindingSource(Frozen):
    """One tool's report of a finding. Kept for every tool after dedup, with its own severity."""

    tool: str
    rule_id: str
    severity: Severity


class Finding(Frozen):
    id: str
    check_id: str
    layer: Layer
    severity: Severity
    confidence: Confidence
    title: str
    message: str
    source_tool: str
    evidence: Evidence
    node_ids: list[str] = []
    fix_type: FixType
    needs_verification: bool = False
    sources: list[FindingSource] = []
    category: str | None = None
    cwe: list[str] = []
    attrs: dict[str, JsonValue] = {}

    @model_validator(mode="after")
    def _check(self) -> "Finding":
        if self.evidence.span is None:
            raise ValueError("a finding must store the exact syntax node span")
        expected = stable_finding_id(self.check_id, self.evidence.file, self.node_ids)
        if self.id != expected:
            raise ValueError("id does not match stable_finding_id(check_id, file, node_ids)")
        return self
