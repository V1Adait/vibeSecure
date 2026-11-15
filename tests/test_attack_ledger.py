"""The attack ledger keeps the run and its steps on disk; the gate approves or rejects each action before it runs."""

from __future__ import annotations

from pathlib import Path

import pytest

from vibesecure.attack.gate import Gate
from vibesecure.attack.ledger import LEDGER_FILE, Ledger
from vibesecure.schema.attack import ActionKind, Approval, AttackClass, AttackMode, AttackScope, Outcome


def _ledger(tmp_path: Path, mode: AttackMode = AttackMode.MANUAL) -> Ledger:
    return Ledger.create(tmp_path, target_url="http://127.0.0.1:8000", scope=AttackScope.ENDPOINT, mode=mode, focus="/orders/{id}")


def test_create_writes_a_valid_ledger_that_loads_back_the_same(tmp_path: Path) -> None:
    led = _ledger(tmp_path)
    assert (tmp_path / LEDGER_FILE).is_file()
    again = Ledger.load(tmp_path)
    assert again.run.id == led.run.id
    assert again.run.target_url == "http://127.0.0.1:8000"
    assert again.run.scope is AttackScope.ENDPOINT
    assert again.run.focus == "/orders/{id}"
    assert again.run.mode is AttackMode.MANUAL
    assert again.run.steps == []


def test_add_appends_steps_in_order_with_stable_ids(tmp_path: Path) -> None:
    led = _ledger(tmp_path)
    a = led.add(ActionKind.REQUEST, "try another user's order", "GET /orders/41", attack_class=AttackClass.IDOR, target="/orders/41")
    b = led.add(ActionKind.SCRIPT, "start the app", "uvicorn app:app")
    assert a.seq == 1 and b.seq == 2
    assert a.id != b.id
    assert a.approval is Approval.PENDING and a.outcome is Outcome.PENDING
    # the ids are a function of run id + seq, so a reload gives the same ids
    assert [s.id for s in Ledger.load(tmp_path).run.steps] == [a.id, b.id]


def test_update_changes_a_step_and_unknown_id_raises(tmp_path: Path) -> None:
    led = _ledger(tmp_path)
    step = led.add(ActionKind.REQUEST, "x", "GET /x")
    led.update(step.id, approval=Approval.APPROVED, outcome=Outcome.SUCCEEDED, detail="200, saw another user's data")
    reloaded = Ledger.load(tmp_path).run.steps[0]
    assert reloaded.approval is Approval.APPROVED
    assert reloaded.outcome is Outcome.SUCCEEDED
    assert reloaded.detail == "200, saw another user's data"
    with pytest.raises(KeyError):
        led.update("nope")


def test_writes_are_atomic_no_temp_left_behind(tmp_path: Path) -> None:
    led = _ledger(tmp_path)
    led.add(ActionKind.REQUEST, "x", "GET /x")
    assert not list(tmp_path.glob("*.tmp"))


def test_set_status(tmp_path: Path) -> None:
    led = _ledger(tmp_path)
    led.set_status("done")
    assert Ledger.load(tmp_path).run.status == "done"


def test_gate_auto_mode_lets_actions_through_without_asking(tmp_path: Path) -> None:
    led = _ledger(tmp_path, AttackMode.AUTO)
    calls: list[str] = []
    gate = Gate(led, AttackMode.AUTO, approver=lambda s: calls.append(s.id) or True)  # type: ignore[func-returns-value]
    step = gate.submit(ActionKind.REQUEST, "probe", "GET /health")
    assert step.approval is Approval.AUTO
    assert gate.may_run(step) is True
    assert calls == []  # the approver is never consulted in auto mode


def test_gate_manual_mode_approve_then_run(tmp_path: Path) -> None:
    led = _ledger(tmp_path)
    seen: list[tuple[str, str]] = []

    def approve(step) -> bool:  # type: ignore[no-untyped-def]
        seen.append((step.summary, step.action))
        return True

    gate = Gate(led, AttackMode.MANUAL, approver=approve)
    step = gate.submit(ActionKind.SCRIPT, "start the app", "uvicorn app:app --port 8000")
    assert seen == [("start the app", "uvicorn app:app --port 8000")]  # the person sees intent and the exact action
    assert step.approval is Approval.APPROVED
    assert gate.may_run(step) is True


def test_gate_manual_mode_reject_blocks_the_action(tmp_path: Path) -> None:
    led = _ledger(tmp_path)
    gate = Gate(led, AttackMode.MANUAL, approver=lambda s: False)
    step = gate.submit(ActionKind.SCRIPT, "rm the db", "rm -rf data/")
    assert step.approval is Approval.REJECTED
    assert step.outcome is Outcome.BLOCKED
    assert gate.may_run(step) is False


def test_gate_manual_mode_fails_closed(tmp_path: Path) -> None:
    led = _ledger(tmp_path)
    # no approver at all: reject
    assert Gate(led, AttackMode.MANUAL, approver=None).submit(ActionKind.REQUEST, "x", "GET /x").approval is Approval.REJECTED
    # an approver that raises: reject, do not run
    def boom(step) -> bool:  # type: ignore[no-untyped-def]
        raise RuntimeError("ui closed")

    step = Gate(led, AttackMode.MANUAL, approver=boom).submit(ActionKind.REQUEST, "y", "GET /y")
    assert step.approval is Approval.REJECTED and step.outcome is Outcome.BLOCKED
