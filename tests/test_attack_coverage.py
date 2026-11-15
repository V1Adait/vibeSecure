"""The coverage table keys the red team to the full OWASP frame and reflects what the steps proved or attempted."""

from __future__ import annotations

from pathlib import Path

from vibesecure.attack.coverage import counts, coverage_table
from vibesecure.attack.ledger import Ledger
from vibesecure.l2 import owasp
from vibesecure.schema.attack import ActionKind, Approval, AttackMode, AttackScope, Coverage, Outcome


def _ledger(tmp_path: Path) -> Ledger:
    return Ledger.create(tmp_path, target_url="http://127.0.0.1", scope=AttackScope.REPO, mode=AttackMode.AUTO)


def test_every_owasp_category_appears_and_defaults_to_not_attempted(tmp_path: Path) -> None:
    table = coverage_table(_ledger(tmp_path).run)
    assert set(table) == set(owasp.ALL)  # all 30, nothing missing or extra
    assert all(v is Coverage.NOT_ATTEMPTED for v in table.values())


def test_a_succeeded_step_proves_its_category(tmp_path: Path) -> None:
    led = _ledger(tmp_path)
    s = led.add(ActionKind.REQUEST, "idor", "GET /orders/41", owasp=["A01"], approval=Approval.AUTO)
    led.update(s.id, outcome=Outcome.SUCCEEDED)
    table = coverage_table(led.run)
    assert table["A01"] is Coverage.PROVEN


def test_an_attempted_step_that_held_marks_attempted(tmp_path: Path) -> None:
    led = _ledger(tmp_path)
    s = led.add(ActionKind.REQUEST, "xss", "GET /q?x=<script>", owasp=["A05", "LLM05"], approval=Approval.AUTO)
    led.update(s.id, outcome=Outcome.FAILED)
    table = coverage_table(led.run)
    assert table["A05"] is Coverage.ATTEMPTED
    assert table["LLM05"] is Coverage.ATTEMPTED


def test_blocked_steps_are_not_attempts(tmp_path: Path) -> None:
    led = _ledger(tmp_path)
    led.add(ActionKind.REQUEST, "rce", "POST /run", owasp=["ASI05"], approval=Approval.REJECTED, outcome=Outcome.BLOCKED)
    assert coverage_table(led.run)["ASI05"] is Coverage.NOT_ATTEMPTED


def test_explicit_not_applicable_is_kept_but_a_proof_still_wins(tmp_path: Path) -> None:
    led = _ledger(tmp_path)
    led.set_coverage("ASI06", Coverage.NOT_APPLICABLE)  # no memory surface, says the orchestrator
    assert coverage_table(led.run)["ASI06"] is Coverage.NOT_APPLICABLE
    # but if an attack later proves it, the proof overrides the declaration
    s = led.add(ActionKind.REQUEST, "poison", "POST /chat", owasp=["ASI06"], approval=Approval.AUTO)
    led.update(s.id, outcome=Outcome.SUCCEEDED)
    assert coverage_table(led.run)["ASI06"] is Coverage.PROVEN


def test_counts_add_up_to_the_whole_list(tmp_path: Path) -> None:
    table = coverage_table(_ledger(tmp_path).run)
    c = counts(table)
    assert sum(c.values()) == len(owasp.ALL)
    assert c["not_attempted"] == len(owasp.ALL)
