"""The watcher-side red team CLI verbs: pending, approve, reject. (run/serve need a model or a live stdio peer.)"""

from __future__ import annotations

from pathlib import Path

from vibesecure.attack.approve import read_decision
from vibesecure.attack.ledger import Ledger
from vibesecure.cli.main import main
from vibesecure.schema.attack import ActionKind, Approval, AttackMode, AttackScope


def test_pending_lists_waiting_actions(tmp_path: Path, capsys) -> None:  # type: ignore[no-untyped-def]
    led = Ledger.create(tmp_path, target_url="http://127.0.0.1", scope=AttackScope.REPO, mode=AttackMode.MANUAL)
    step = led.add(ActionKind.SCRIPT, "start the app", "uvicorn app:app", approval=Approval.PENDING)
    assert main(["attack", "pending", str(tmp_path)]) == 0
    out = capsys.readouterr().out
    assert step.id in out
    assert "start the app" in out


def test_approve_and_reject_write_decisions(tmp_path: Path) -> None:
    assert main(["attack", "approve", str(tmp_path), "step-a"]) == 0
    assert read_decision(tmp_path, "step-a") is True
    assert main(["attack", "reject", str(tmp_path), "step-b"]) == 0
    assert read_decision(tmp_path, "step-b") is False


def test_pending_on_a_non_run_is_a_usage_error(tmp_path: Path) -> None:
    assert main(["attack", "pending", str(tmp_path / "nope")]) == 2
