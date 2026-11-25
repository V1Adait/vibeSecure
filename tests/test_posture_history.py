"""Posture's score over time: control states compared with the previous run, findings by stable id, and the trend."""

from __future__ import annotations

from typing import Any

from vibesecure.improve import history, scorecard
from vibesecure.improve.scorecard import Inputs
from vibesecure.schema.evidence import Evidence, SyntaxSpan
from vibesecure.schema.finding import Finding, FixType, Layer, Severity, stable_finding_id


def _xss(file: str) -> Finding:
    ev = Evidence(file=file, start_line=3, end_line=3, span=SyntaxSpan(node_type="text_range", start_col=1, end_col=2), extraction_method="t")
    return Finding(id=stable_finding_id("vibesecure.js.xss", file, ["render"]), check_id="vibesecure.js.xss", layer=Layer.L0,
                   severity=Severity.HIGH, confidence=0.9, title="xss", message="m", source_tool="opengrep", evidence=ev,
                   node_ids=["render"], fix_type=FixType.MECHANICAL, cwe=["CWE-79"])  # fmt: skip


def test_no_previous_run_means_no_comparison() -> None:
    assert history.compare(scorecard.decide(Inputs()), None) is None


def test_changed_controls_and_findings_by_stable_id() -> None:
    items: dict[str, dict[str, Any]] = {"W11": {"state": "failed", "reason": "open", "title": "Admin"}}
    before = scorecard.decide(Inputs(ship_items=items, scan_ran=True, scan_findings=[_xss("a.ts"), _xss("b.ts")]))
    fixed: dict[str, dict[str, Any]] = {"W11": {"state": "passed", "reason": "auth added", "title": "Admin"}}
    after = scorecard.decide(Inputs(ship_items=fixed, scan_ran=True, scan_findings=[_xss("b.ts"), _xss("c.ts")]))
    since = history.compare(after, before)
    assert since is not None
    assert since["controls"] == [{"control": "C01", "title": "Admin and internal routes need a login", "before": "unprotected", "after": "protected"}]
    assert [f["id"] for f in since["gone_findings"]] == [_xss("a.ts").id]
    assert [f["id"] for f in since["new_findings"]] == [_xss("c.ts").id]
    assert since["new_findings"][0]["text"] == "high: xss (c.ts)"


def test_the_same_run_twice_shows_nothing_changed() -> None:
    card = scorecard.decide(Inputs(scan_ran=True, scan_findings=[_xss("a.ts")]))
    assert history.compare(card, card) == {"controls": [], "new_findings": [], "gone_findings": []}
