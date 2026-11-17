"""The attack ledger: the run and its steps, on disk.

The orchestrator never holds the run in its context; code keeps it here so a run survives a crash and so token cost does
not grow with the number of steps. One JSON file holds one run. Writes are atomic (write a temp file, then replace), so a
half-written file never becomes the ledger.
"""

from __future__ import annotations

import hashlib
import json
import os
import time
from collections.abc import Callable
from pathlib import Path

from vibesecure.schema.attack import (
    ActionKind,
    Approval,
    AttackClass,
    AttackMode,
    AttackRun,
    AttackScope,
    AttackStep,
    Coverage,
    Outcome,
    step_id,
)

LEDGER_FILE = "attack.json"


def _retry[T](op: Callable[[], T], tries: int = 20) -> T:
    """On Windows a file being replaced cannot be opened for a moment, and one open for reading cannot be replaced: the
    serve process writes the ledger while the app reads it. Wait it out briefly; any other error, or a lasting one, raises."""
    for i in range(tries):
        try:
            return op()
        except PermissionError:
            if i == tries - 1:
                raise
            time.sleep(0.025)
    raise AssertionError("unreachable")


def _run_id(target_url: str) -> str:
    return hashlib.sha256(f"{target_url}|{time.time_ns()}".encode()).hexdigest()[:16]


class Ledger:
    """Owns one ledger file. Every change is written through at once; `run` is the current state in memory."""

    def __init__(self, path: Path, run: AttackRun) -> None:
        self.path = path
        self.run = run

    @classmethod
    def create(cls, out_dir: Path, *, target_url: str, scope: AttackScope, mode: AttackMode, focus: str | None = None) -> "Ledger":
        out_dir.mkdir(parents=True, exist_ok=True)
        run = AttackRun(id=_run_id(target_url), target_url=target_url, scope=scope, focus=focus, mode=mode)
        ledger = cls(out_dir / LEDGER_FILE, run)
        ledger._write()
        return ledger

    @classmethod
    def load(cls, out_dir: Path) -> "Ledger":
        path = out_dir / LEDGER_FILE
        run = AttackRun.model_validate_json(_retry(lambda: path.read_text(encoding="utf-8")))
        return cls(path, run)

    def _write(self) -> None:
        tmp = self.path.with_suffix(self.path.suffix + ".tmp")
        tmp.write_text(self.run.model_dump_json(indent=1), encoding="utf-8")
        _retry(lambda: os.replace(tmp, self.path))  # atomic on Windows and POSIX

    def add(
        self,
        kind: ActionKind,
        summary: str,
        action: str,
        *,
        attack_class: AttackClass | None = None,
        owasp: list[str] | None = None,
        target: str | None = None,
        approval: Approval = Approval.PENDING,
        outcome: Outcome = Outcome.PENDING,
    ) -> AttackStep:
        seq = len(self.run.steps) + 1
        step = AttackStep(
            id=step_id(self.run.id, seq), seq=seq, kind=kind, attack_class=attack_class, owasp=owasp or [],
            summary=summary, action=action, target=target, approval=approval, outcome=outcome,
        )
        self.run = self.run.model_copy(update={"steps": [*self.run.steps, step]})
        self._write()
        return step

    def update(self, sid: str, *, approval: Approval | None = None, outcome: Outcome | None = None, detail: str | None = None) -> AttackStep:
        steps = list(self.run.steps)
        for i, step in enumerate(steps):
            if step.id == sid:
                changes: dict[str, object] = {}
                if approval is not None:
                    changes["approval"] = approval
                if outcome is not None:
                    changes["outcome"] = outcome
                if detail is not None:
                    changes["detail"] = detail
                steps[i] = step.model_copy(update=changes)
                self.run = self.run.model_copy(update={"steps": steps})
                self._write()
                return steps[i]
        raise KeyError(sid)

    def set_scope(self, scope: AttackScope, focus: str | None) -> None:
        """Record the scope the operator agreed in a live session (one feature, several, an endpoint, or the whole app)."""
        self.run = self.run.model_copy(update={"scope": scope, "focus": (focus or None) if scope is not AttackScope.REPO else None})
        self._write()

    def set_status(self, status: str) -> None:
        self.run = self.run.model_copy(update={"status": status})
        self._write()

    def set_coverage(self, category: str, status: Coverage) -> None:
        """Record where an OWASP category ended (the orchestrator's call, e.g. not_applicable). proven/attempted are also
        derived from the steps at report time (attack/coverage.py); an explicit mark here wins."""
        self.run = self.run.model_copy(update={"coverage": {**self.run.coverage, category: status}})
        self._write()
