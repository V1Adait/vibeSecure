"""Approval across processes, on disk.

Our MCP server runs as a subprocess Claude Code launched, so the gate and ledger live there, but the person's yes/no comes
from somewhere else — the app window, or a `vibesecure attack approve` command. They meet on disk: the server writes each
pending step to the ledger (it is the only writer of the ledger), and the watcher writes a small decision file the server
polls for. One file per step, so the two sides never fight over the same file. If no decision comes within the timeout the
server treats it as a rejection — it never runs an action on a guess.
"""

from __future__ import annotations

import json
import os
import time
from pathlib import Path

from vibesecure.schema.attack import AttackRun, AttackStep, Approval

DECISIONS = "decisions"
DEFAULT_TIMEOUT = 600  # seconds the server waits for the person before failing closed
POLL = 0.4


def _decisions_dir(out_dir: Path) -> Path:
    d = out_dir / DECISIONS
    d.mkdir(parents=True, exist_ok=True)
    return d


def decision_path(out_dir: Path, step_id: str) -> Path:
    return _decisions_dir(out_dir) / f"{step_id}.json"


def write_decision(out_dir: Path, step_id: str, approved: bool, by: str = "person") -> None:
    """The watcher's side (app or CLI). Atomic, so the server never reads a half-written decision."""
    path = decision_path(out_dir, step_id)
    tmp = path.with_suffix(".json.tmp")
    tmp.write_text(json.dumps({"approved": approved, "by": by, "ts": time.time()}), encoding="utf-8")
    os.replace(tmp, path)


def read_decision(out_dir: Path, step_id: str) -> bool | None:
    """The approved flag for a step, or None if no decision has been written yet."""
    try:
        return bool(json.loads(decision_path(out_dir, step_id).read_text(encoding="utf-8"))["approved"])
    except (OSError, ValueError, KeyError):
        return None


def pending_steps(run: AttackRun, out_dir: Path) -> list[AttackStep]:
    """Steps waiting for the person: approval still PENDING and no decision written. For the app and the CLI to show."""
    return [s for s in run.steps if s.approval is Approval.PENDING and read_decision(out_dir, s.id) is None]


class DiskApprover:
    """The server's approver: block until the person's decision for this step appears on disk, or time out to a rejection."""

    def __init__(self, out_dir: Path, timeout: float = DEFAULT_TIMEOUT, poll: float = POLL) -> None:
        self.out_dir = out_dir
        self.timeout = timeout
        self.poll = poll

    def __call__(self, step: AttackStep) -> bool:
        deadline = time.monotonic() + self.timeout
        while time.monotonic() < deadline:
            decided = read_decision(self.out_dir, step.id)
            if decided is not None:
                return decided
            time.sleep(self.poll)
        return False  # no answer in time: fail closed, never run
