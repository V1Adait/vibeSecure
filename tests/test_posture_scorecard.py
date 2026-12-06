from __future__ import annotations

import sys
from pathlib import Path
from typing import Any

from vibesecure.improve import controls, prompts, scorecard, ship
from vibesecure.improve.scorecard import Inputs
from vibesecure.schema.attack import Coverage
from vibesecure.schema.evidence import Evidence, SyntaxSpan
from vibesecure.schema.finding import Finding, FixType, Layer, Severity, stable_finding_id
from vibesecure.schema.posture import ControlState, Effect, Group, Source
from vibesecure.schema.ship import PhaseState

from tests.test_ship_run import AGENT, _no_network, _site, scanned  # noqa: F401  (the fixture)


def _finding(check: str, layer: Layer, cwe: list[str], owasp: list[str] | None = None, **attrs: Any) -> Finding:
    ev = Evidence(file="app.py", start_line=1, end_line=1, span=SyntaxSpan(node_type="text_range", start_col=1, end_col=2),
                  extraction_method="test")  # fmt: skip
    return Finding(id=stable_finding_id(check, "app.py", [check]), check_id=check, layer=layer, severity=Severity.HIGH,
                   confidence=0.9, title=check, message="m", source_tool="t", evidence=ev, node_ids=[check],
                   fix_type=FixType.GUIDANCE, cwe=cwe, attrs={**({"owasp": list(owasp)} if owasp else {}), **attrs})  # type: ignore[dict-item]  # fmt: skip


def _states(inp: Inputs) -> dict[str, ControlState]:
    return {r.control: r.state for r in scorecard.decide(inp).controls}


def test_the_catalogue_is_the_40_approved_controls_in_eight_groups() -> None:
    ids = [c.id for c in controls.CONTROLS]
    assert ids == [f"C{n:02d}" for n in range(1, 41)]
    assert {c.group for c in controls.CONTROLS} == set(Group)
    assert controls.BY_CONTROL["C01"].blocks and not controls.BY_CONTROL["C11"].blocks  # W11 blocks, W3 warns


def test_with_no_evidence_every_control_is_unknown_and_the_score_is_zero() -> None:
    card = scorecard.decide(Inputs())
    assert {r.state for r in card.controls} == {ControlState.UNKNOWN}
    assert card.score.percent == 0 and card.score.unknown == 40


def test_ship_items_decide_their_controls_and_not_applicable_is_left_out_of_the_score() -> None:
    quote = [{"file": "server.py", "quote": "def admin():"}]
    items: dict[str, dict[str, Any]] = {"W11": {"state": "failed", "reason": "no auth", "title": "Admin routes", "quotes": quote},
             "W2": {"state": "passed", "reason": "none found", "title": "No secret"},
             "A5": {"state": "not_applicable", "reason": "no tools", "title": "Tools"},
             "W1": {"state": "not_checked", "reason": "dropped", "title": "Debug"}}  # fmt: skip
    card = scorecard.decide(Inputs(ship_items=items))
    by = {r.control: r for r in card.controls}
    assert by["C01"].state is ControlState.UNPROTECTED and by["C01"].evidence[0].quotes[0].quote == "def admin():"
    assert by["C07"].state is ControlState.PROTECTED
    assert by["C27"].state is ControlState.NOT_APPLICABLE
    assert by["C14"].state is ControlState.UNKNOWN  # a not-checked item is no evidence
    assert card.score.not_applicable == 1 and card.score.protected == 1
    assert card.score.percent == round(100 * 1 / 39)


def test_a_review_finding_counts_only_for_the_controls_its_cwe_belongs_to() -> None:
    sqli = _finding("review.sqli", Layer.L2, ["CWE-89"], ["A05"], quote="cur.execute(q + name)")
    inp = Inputs(review_categories={"A05": {"status": "found", "note": ""}}, review_findings=[sqli])
    card = scorecard.decide(inp)
    by = {r.control: r for r in card.controls}
    assert by["C16"].state is ControlState.UNPROTECTED and by["C16"].evidence[0].quotes[0].quote == "cur.execute(q + name)"
    assert by["C17"].state is ControlState.PROTECTED  # the reviewer looked at A05; the XSS control has no finding of its own


def test_a_category_the_review_only_found_other_problems_in_does_not_protect_a_control_its_own_check_could_not_settle() -> None:
    found = {"A01": {"status": "found", "note": "BOLA"}, "A07": {"status": "found", "note": "login bypass"}}
    ship = {"W7": {"state": "not_checked", "reason": "give the deployed URL", "title": "Cookies"},
            "W13": {"state": "not_applicable", "reason": "the project does not use Supabase", "title": "RLS"}}
    s = _states(Inputs(review_categories=found, ship_items=ship))
    assert s["C05"] is ControlState.UNKNOWN  # cookie flags: the check could not tell, a login-bypass finding is no answer
    assert s["C03"] is ControlState.NOT_APPLICABLE  # no Supabase: A01's findings are not row-level security
    # with no Ship word either way the review's look at the category still counts, as before
    assert _states(Inputs(review_categories=found))["C05"] is ControlState.PROTECTED


def test_review_categories_checked_and_not_applicable() -> None:
    inp = Inputs(review_categories={"LLM07": {"status": "checked", "note": "no secret in prompts"},
                                    "ASI07": {"status": "not_applicable", "note": "one agent"},
                                    "ASI09": {"status": "not_reviewed"}})  # fmt: skip
    s = _states(inp)
    assert s["C09"] is ControlState.PROTECTED and s["C30"] is ControlState.NOT_APPLICABLE and s["C33"] is ControlState.UNKNOWN


def test_an_unenforced_stated_rule_marks_c21_and_a_finished_review_without_one_protects_it() -> None:
    broken = _finding("review.rule", Layer.L2, [], ["LLM01"], promise={"file": "prompt.md", "line": 3, "quote": "never refund"})
    assert _states(Inputs(review_categories={}, review_findings=[broken]))["C21"] is ControlState.UNPROTECTED
    assert _states(Inputs(review_categories={}))["C21"] is ControlState.PROTECTED
    assert _states(Inputs())["C21"] is ControlState.UNKNOWN  # no review, no word on it


def test_scan_findings_by_cwe_or_check_id() -> None:
    xss = _finding("vibesecure.js.xss", Layer.L0, ["CWE-79"])
    ci = _finding("zizmor.template-injection", Layer.L0, [])
    s = _states(Inputs(scan_ran=True, scan_findings=[xss, ci]))
    assert s["C17"] is ControlState.UNPROTECTED and s["C40"] is ControlState.UNPROTECTED and s["C16"] is ControlState.UNKNOWN


def test_red_team_proofs_attempts_and_missing_surfaces() -> None:
    cov = {"LLM01": Coverage.PROVEN, "LLM05": Coverage.ATTEMPTED, "ASI07": Coverage.NOT_APPLICABLE}
    s = _states(Inputs(red_team=cov))
    assert s["C20"] is ControlState.UNPROTECTED and s["C18"] is ControlState.PROTECTED and s["C30"] is ControlState.NOT_APPLICABLE


def test_against_wins_over_for_and_evidence_lists_against_first() -> None:
    items = {"A7": {"state": "passed", "reason": "escaped", "title": "Output"}}
    card = scorecard.decide(Inputs(ship_items=items, red_team={"LLM05": Coverage.PROVEN}))
    c18 = next(r for r in card.controls if r.control == "C18")
    assert c18.state is ControlState.UNPROTECTED
    assert [e.effect for e in c18.evidence] == [Effect.AGAINST, Effect.FOR]


def test_malicious_packages_from_ships_osv_hits() -> None:
    bad = [{"finding": "f1", "name": "evil 1.0.0: MAL-2025-1", "severity": "critical"}]
    assert _states(Inputs(ship_osv=bad))["C38"] is ControlState.UNPROTECTED
    assert _states(Inputs(ship_osv=[{"finding": "f2", "name": "x 1: GHSA-1", "severity": "high"}]))["C38"] is ControlState.PROTECTED
    assert _states(Inputs(ship_osv=None))["C38"] is ControlState.UNKNOWN  # OSV did not run


def test_evaluate_runs_decide_c35() -> None:
    assert _states(Inputs(evaluate={"cases": 10, "pass": 8, "fail": 2}))["C35"] is ControlState.UNPROTECTED
    assert _states(Inputs(evaluate={"cases": 10, "pass": 10, "fail": 0}))["C35"] is ControlState.PROTECTED
    assert _states(Inputs(evaluate={"cases": 0}))["C35"] is ControlState.UNKNOWN


def test_gather_reads_a_real_scan_and_ship_run(scanned: Path, tmp_path: Path) -> None:  # noqa: F811
    script = tmp_path / "agent.py"
    script.write_text(f"SHIP = {prompts.SHIP!r}\n" + AGENT, encoding="utf-8")
    ship.run(scanned, say=lambda s: None, cache_dir=tmp_path / "cache", fetch=_no_network, exe=sys.executable,
             agent_args=(str(script),), get=_site, use_agent=True)  # fmt: skip
    card = scorecard.build(scanned, tmp_path / "cache")
    sources = {s.source: s.state for s in card.sources}
    assert sources[Source.SHIP] is PhaseState.CURRENT and sources[Source.SCAN] is PhaseState.CURRENT
    assert sources[Source.REVIEW] is PhaseState.NOT_RUN and sources[Source.RED_TEAM] is PhaseState.NOT_RUN
    by = {r.control: r for r in card.controls}
    assert by["C01"].state is ControlState.UNPROTECTED  # the stand-in agent failed W11
    assert by["C01"].evidence[0].source is Source.SHIP
    assert card.score.percent is not None and card.score.unprotected >= 1


def test_an_out_of_date_ship_run_gives_no_evidence(scanned: Path, tmp_path: Path) -> None:  # noqa: F811
    script = tmp_path / "agent.py"
    script.write_text(f"SHIP = {prompts.SHIP!r}\n" + AGENT, encoding="utf-8")
    ship.run(scanned, say=lambda s: None, cache_dir=tmp_path / "cache", fetch=_no_network, exe=sys.executable,
             agent_args=(str(script),), get=_site, use_agent=True)  # fmt: skip
    (tmp_path / "app" / "server.py").write_text("def admin():\n    return []\n", encoding="utf-8")  # the code changed
    card = scorecard.build(scanned, tmp_path / "cache")
    assert {s.source: s.state for s in card.sources}[Source.SHIP] is PhaseState.OUT_OF_DATE
    assert next(r for r in card.controls if r.control == "C01").state is ControlState.UNKNOWN
