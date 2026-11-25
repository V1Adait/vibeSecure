"""Posture's roadmap (docs/decisions.md, 2026-11-25): code's tiers and fallback order, what would settle an unknown
control, each step's fix prompt, and the code check of the agent's order, notes and merges."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from vibesecure.improve import roadmap, scorecard
from vibesecure.improve.scorecard import Inputs
from vibesecure.l2.verify import Repo as QuoteRepo
from vibesecure.schema.posture import Scorecard, Source, SourceStatus
from vibesecure.schema.ship import PhaseState

QUOTE = [{"file": "server.py", "quote": "def admin():"}]


def _card() -> Scorecard:
    """C01 and C22 unprotected in tier 1 (Ship blocks), C04 in tier 2 (Ship warns), C07 protected, the rest unknown."""
    items: dict[str, dict[str, Any]] = {
        "W11": {"state": "failed", "reason": "no auth", "title": "Admin", "quotes": QUOTE},
        "A3": {"state": "failed", "reason": "no limit", "title": "AI rate limit", "quotes": QUOTE},
        "W12": {"state": "failed", "reason": "no limit", "title": "Login rate limit", "quotes": [{"file": "auth.py", "quote": "def login():"}]},
        "W2": {"state": "passed", "reason": "none", "title": "No secret"},
    }
    sources = [SourceStatus(source=Source.SHIP, state=PhaseState.CURRENT), SourceStatus(source=Source.REVIEW, state=PhaseState.NOT_RUN),
               SourceStatus(source=Source.RED_TEAM, state=PhaseState.OUT_OF_DATE)]  # fmt: skip
    return scorecard.decide(Inputs(ship_items=items, sources=sources))


def _repo(tmp_path: Path) -> QuoteRepo:
    root = tmp_path / "app"
    root.mkdir()
    (root / "server.py").write_text("def admin():\n    return users()\n", encoding="utf-8")
    (root / "auth.py").write_text("def login():\n    pass\n", encoding="utf-8")
    return QuoteRepo(root, [], None)


def _answer(card: Scorecard) -> list[dict[str, Any]]:
    return [{"controls": [r.control]} for r in roadmap.code_order(card)]


def test_code_puts_blockers_first_then_warnings_then_unknowns() -> None:
    plan = roadmap.by_code(_card())
    assert plan.ordered_by == "code" and len(plan.steps) == 39  # C07 is protected, so not on the roadmap
    assert [s.controls[0] for s in plan.steps[:3]] == ["C01", "C22", "C04"]
    assert [s.tier for s in plan.steps[:3]] == [1, 1, 2] and {s.tier for s in plan.steps[3:]} == {3}


def test_an_unknown_step_says_what_would_settle_it() -> None:
    steps = {s.controls[0]: s for s in roadmap.by_code(_card()).steps}
    assert "run the security review" in steps["C02"].settle_by
    assert "run the red team again: it ran on older code" in steps["C02"].settle_by
    assert steps["C12"].settle_by[0] == "run Ship with the deployed URL"  # W4 needs the URL
    assert steps["C01"].settle_by == []  # tier 1 and 2 steps need fixing, not settling


def test_a_steps_fix_prompt_fences_its_evidence() -> None:
    step = roadmap.by_code(_card()).steps[0]
    assert step.fix_prompt.startswith("You are fixing security issues")
    assert "The control to add: Admin and internal routes need a login." in step.fix_prompt
    assert "```text\ncontrol: C01" in step.fix_prompt and "def admin():" in step.fix_prompt
    assert roadmap.by_code(_card()).steps[-1].fix_prompt == ""  # an unknown control has nothing to fix yet


def test_the_agent_may_reorder_within_a_tier_and_its_checked_note_is_kept(tmp_path: Path) -> None:
    card = _card()
    ans = _answer(card)
    ans[0], ans[1] = {"controls": ["C22"], "note": "The chat endpoint is public.", "quotes": QUOTE}, {"controls": ["C01"]}
    plan = roadmap.check(ans, card, _repo(tmp_path))
    assert plan.ordered_by == "agent" and [s.controls for s in plan.steps[:2]] == [["C22"], ["C01"]]
    assert plan.steps[0].note == "The chat endpoint is public." and plan.steps[0].quotes[0].file == "server.py"


def test_a_note_with_a_bad_quote_or_none_is_dropped_but_the_order_stands(tmp_path: Path) -> None:
    card = _card()
    ans = _answer(card)
    ans[0] = {"controls": ["C01"], "note": "x", "quotes": [{"file": "server.py", "quote": "not there"}]}
    ans[1] = {"controls": ["C22"], "note": "no quote"}
    plan = roadmap.check(ans, card, _repo(tmp_path))
    assert plan.ordered_by == "agent" and plan.steps[0].note is None and plan.steps[1].note is None
    assert [d["reason"] for d in plan.dropped] == ["the quote is not in server.py", "a note needs a quote of the code"]


def test_any_missing_repeated_or_out_of_tier_control_falls_back_to_codes_order(tmp_path: Path) -> None:
    card, repo = _card(), _repo(tmp_path)
    missing = _answer(card)[1:]
    repeated = [*_answer(card), {"controls": ["C01"]}]
    unknown = [*_answer(card), {"controls": ["C07"]}]  # protected: not on the roadmap
    swapped = _answer(card)
    swapped[1], swapped[2] = swapped[2], swapped[1]  # the tier 2 step before a tier 1 step
    mixed = [{"controls": ["C01", "C04"], "quotes": QUOTE, "note": "n"}, *[s for s in _answer(card) if s["controls"][0] not in ("C01", "C04")]]
    for bad in (missing, repeated, unknown, swapped, mixed, "nonsense", [{"no": "controls"}]):
        plan = roadmap.check(bad, card, repo)
        assert plan.ordered_by == "code" and plan.dropped and [s.controls[0] for s in plan.steps[:3]] == ["C01", "C22", "C04"]


def test_a_merge_counts_only_on_a_shared_quoted_file(tmp_path: Path) -> None:
    card, repo = _card(), _repo(tmp_path)
    rest = [s for s in _answer(card) if s["controls"][0] not in ("C01", "C22")]
    merged = roadmap.check([{"controls": ["C01", "C22"], "note": "One auth middleware on server.py covers both.", "quotes": QUOTE}, *rest], card, repo)
    assert merged.steps[0].controls == ["C01", "C22"] and merged.steps[0].tier == 1
    other = [{"file": "auth.py", "quote": "def login():"}]
    split = roadmap.check([{"controls": ["C01", "C22"], "note": "n", "quotes": other}, *rest], card, repo)
    assert [s.controls for s in split.steps[:2]] == [["C01"], ["C22"]]
    assert split.dropped[0]["reason"] == "the merged controls share no quoted file"
