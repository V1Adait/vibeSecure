"""Ship's verdict rule (2026-11-20): the rule's no-go, "not ready" for missing or stale phases and for blocking items this
run could have checked (option B), the agent's dismissible blockers, and the person's saved marks."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from vibesecure.cache import snapshot
from vibesecure.improve import verdict as v
from vibesecure.schema.ship import AgentConcern, How, Quote, ItemResult, ItemState, PhaseState, PhaseStatus, Verdict

CURRENT = [PhaseStatus(phase=p, state=PhaseState.CURRENT) for p in ("scan", "red_team", "evaluate")]
QUOTE = [{"file": "a.py", "quote": "x = 1"}]


def _ok(item: str) -> ItemResult:
    return ItemResult(item=item, state=ItemState.PASSED, by=How.CODE, reason="ok")


def _concern(blocking: bool = True) -> AgentConcern:
    return AgentConcern.model_validate({"id": "c1", "title": "t", "explanation": "e", "quotes": QUOTE, "blocking": blocking})


def test_everything_passed_and_current_is_go() -> None:
    out = v.decide([_ok("W2"), _ok("W4")], [], CURRENT, url_given=True, supabase_given=False)
    assert out.verdict is Verdict.GO and not out.repository_only


def test_the_rules_blockers_win_and_cannot_be_dismissed() -> None:
    failed = ItemResult(item="W2", state=ItemState.FAILED, blocks=True, by=How.CODE, reason="key in the bundle")
    phases = [PhaseStatus(phase="scan", state=PhaseState.CURRENT, blockers=["high: SQL injection (a.py)"]), *CURRENT[1:]]
    out = v.decide([failed], [_concern()], phases, url_given=True, supabase_given=False)
    assert out.verdict is Verdict.NO_GO
    assert out.rule_blockers == ["W2: key in the bundle", "scan: high: SQL injection (a.py)"]


def test_a_missing_or_stale_phase_is_not_ready_never_go() -> None:
    phases = [CURRENT[0], PhaseStatus(phase="red_team", state=PhaseState.NOT_RUN),
              PhaseStatus(phase="evaluate", state=PhaseState.OUT_OF_DATE, warnings=["3 failed"])]  # fmt: skip
    out = v.decide([_ok("W2")], [], phases, url_given=True, supabase_given=False)
    assert out.verdict is Verdict.NOT_READY
    assert out.not_checked == ["red_team: has not run", "evaluate: ran on older code; run it again"]
    assert out.warnings == []  # a stale phase's counts are not used


def test_without_a_url_the_url_checks_are_excused_and_the_verdict_is_repository_only() -> None:
    items = [_ok("W2"), ItemResult(item="W4", state=ItemState.NOT_CHECKED, reason="no URL"),
             ItemResult(item="W8", state=ItemState.NOT_CHECKED, reason="no URL"),
             ItemResult(item="W13", state=ItemState.PASSED, by=How.AGENT, reason="RLS on", quotes=[Quote(file="a.py", quote="x = 1")])]  # fmt: skip
    out = v.decide(items, [], CURRENT, url_given=False, supabase_given=False)
    assert out.verdict is Verdict.GO and out.repository_only
    assert out.not_checked == ["W4: needs the deployed URL", "W8: needs the deployed URL"]


def test_a_blocking_item_this_run_could_have_checked_is_not_ready() -> None:
    # W7 is also checked by code, and W11 by the agent: left unchecked, neither is excused
    items = [ItemResult(item="W11", state=ItemState.NOT_CHECKED, reason="the agent's quote was not found"),
             ItemResult(item="W7", state=ItemState.NOT_CHECKED, reason="no flags in code"),
             ItemResult(item="W12", state=ItemState.NOT_CHECKED, reason="no answer")]  # fmt: skip
    out = v.decide(items, [], CURRENT, url_given=False, supabase_given=False)
    assert out.verdict is Verdict.NOT_READY
    assert [n.split(":")[0] for n in out.not_checked] == ["W11", "W7"]  # W12 only warns


def test_an_agent_blocker_stops_go_until_the_person_dismisses_it(tmp_path: Path) -> None:
    out = v.decide([_ok("W2")], [_concern()], CURRENT, url_given=True, supabase_given=False)
    assert out.verdict is Verdict.NO_GO_AGENT and out.agent_blockers == ["c1"]
    with pytest.raises(ValueError):
        v.dismiss(tmp_path, "c1", "   ")
    v.dismiss(tmp_path, "c1", "internal tool behind the VPN")
    concerns = v.apply_dismissals([_concern(), _concern(blocking=False).model_copy(update={"id": "c2"})], v.dismissals(tmp_path))
    assert concerns[0].dismissed is not None and concerns[0].dismissed.reason == "internal tool behind the VPN"
    assert concerns[1].dismissed is None
    assert v.decide([_ok("W2")], concerns, CURRENT, url_given=True, supabase_given=False).verdict is Verdict.GO


def test_rotation_marks_are_saved_per_project_and_survive_a_damaged_file(tmp_path: Path) -> None:
    v.mark_rotated(tmp_path, "f" * 64)
    assert [m.fingerprint for m in v.rotation_marks(tmp_path)] == ["f" * 64]
    (tmp_path / v.FOLDER / v.ROTATIONS).write_text("{not json", encoding="utf-8")
    assert v.rotation_marks(tmp_path) == []


def test_phases_are_read_from_the_scan_folder_and_go_stale_when_the_code_changes(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "a.py").write_text("x = 1\n", encoding="utf-8")
    out = tmp_path / "scan"
    out.mkdir()
    assert v.scan_phase(out).state is PhaseState.NOT_RUN
    (out / "report.json").write_text(json.dumps({"findings": [
        {"severity": "high", "title": "SQL injection", "evidence": {"file": "a.py"}},
        {"severity": "medium", "title": "Weak hash", "evidence": {"file": "b.py"}}]}), encoding="utf-8")  # fmt: skip
    snapshot.record(out, repo)
    scan = v.scan_phase(out)
    assert scan.state is PhaseState.CURRENT and scan.blockers == ["high: SQL injection (a.py)"] and len(scan.warnings) == 1
    run = out / "evaluate" / "runs" / "20261120-101010"
    run.mkdir(parents=True)
    (run / "result.json").write_text(json.dumps({"totals": {"fail": 2}, "pass_rate": 80.0}), encoding="utf-8")
    snapshot.record(run, repo)
    assert v.evaluate_phase(out).warnings == ["2 test case(s) failed (80.0% passed)"]
    assert v.red_team_phase(repo, []).state is PhaseState.NOT_RUN
    (repo / "a.py").write_text("x = 2\n", encoding="utf-8")
    assert v.scan_phase(out).state is PhaseState.OUT_OF_DATE
    assert v.evaluate_phase(out).state is PhaseState.OUT_OF_DATE


def test_the_red_team_phase_is_the_newest_finished_run_on_this_repository(tmp_path: Path) -> None:
    from vibesecure.attack.ledger import Ledger
    from vibesecure.schema.attack import AttackMode, AttackScope

    repo, other = tmp_path / "repo", tmp_path / "other"
    for r in (repo, other):
        r.mkdir()
        (r / "a.py").write_text("x = 1\n", encoding="utf-8")
    mine, theirs = tmp_path / "attacks" / "mine", tmp_path / "attacks" / "theirs"
    for d, r in ((mine, repo), (theirs, other)):
        Ledger.create(d, target_url="http://localhost:3000", scope=AttackScope.REPO, mode=AttackMode.MANUAL)
        snapshot.record(d, r)
    assert v.red_team_phase(repo, [mine, theirs]).state is PhaseState.NOT_RUN  # still running
    Ledger.load(mine).set_status("done")
    phase = v.red_team_phase(repo, [mine, theirs])
    assert phase.state is PhaseState.CURRENT and phase.blockers == []
