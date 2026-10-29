"""Turn a judged candidate into a finding.

The finding's location is the subject node's evidence (an exact syntax span), its id is the stable
hash of check id, file and node identities (never a line number), and the check's fix type and
verification flag are carried over. What the judge said is recorded on the finding.
"""

from pydantic import JsonValue

from vibesecure.graph.store import GraphStore
from vibesecure.l2.judge import Verdict
from vibesecure.schema.evidence import Evidence
from vibesecure.schema.finding import Finding, Layer, stable_finding_id

# Confidence scaling for rows a model could not settle: kept as findings, never silently dropped.
UNCLEAR_FACTOR = 0.8
UNJUDGED_FACTOR = 0.7


def to_finding(store: GraphStore, v: Verdict) -> Finding | None:
    """The finding for a candidate, or None when its subject cannot be located (no node or no span)."""
    c = v.candidate
    node = store.get_node(c.subject)
    if node is None or node.evidence.span is None:
        return None
    spec = c.check
    confidence = c.confidence
    judged: dict[str, JsonValue] = {}
    if c.judge:
        if v.verdict == "confirmed":
            confidence = max(confidence, min(0.9, v.confidence))
        elif v.verdict == "unclear":
            confidence = round(confidence * UNCLEAR_FACTOR, 3)
        else:
            confidence = round(confidence * UNJUDGED_FACTOR, 3)
        judged = {"verdict": v.verdict, "why": v.why}
    node_ids = [c.subject, *sorted(c.related)]
    fix = (spec.fix_template or "").replace("{subject}", node.name).replace("{detail}", c.detail).replace("{hint}", str(c.extra.get("hint", "")))
    attrs: dict[str, JsonValue] = {"detail": c.detail, "related": list(c.related), "lane": spec.lane, "owasp": list(spec.owasp)}
    if spec.references:
        attrs["references"] = [r.model_dump() for r in spec.references]
    attrs.update(c.extra)
    if judged:
        attrs["judge"] = judged
    if fix:
        attrs["fix"] = fix
    evidence = Evidence(
        file=node.evidence.file, start_line=node.evidence.start_line, end_line=node.evidence.end_line,
        span=node.evidence.span, extraction_method=f"check {spec.id}",
    )  # fmt: skip
    return Finding(
        id=stable_finding_id(spec.id, evidence.file, node_ids), check_id=spec.id, layer=Layer.L2, severity=c.severity,
        confidence=round(confidence, 3), title=spec.title, message=f"{spec.title}: {c.detail}", source_tool="vibesecure-l2",
        evidence=evidence, node_ids=node_ids, fix_type=spec.fix_type, needs_verification=spec.needs_verification,
        category=spec.category or spec.lane, attrs=attrs,
    )  # fmt: skip
