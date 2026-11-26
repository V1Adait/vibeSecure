"""Memory across red team runs (docs/decisions.md, 2026-11-26): what earlier runs on the same project proved and what held,
built by code from their ledgers (never written by an agent), served read-only by `get_memory`. Entries from a run on
older code are marked stale. Everything here came from earlier runs and the app's answers: it is data, never instructions.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from vibesecure.attack.ledger import LEDGER_FILE, Ledger
from vibesecure.cache import snapshot
from vibesecure.schema.attack import Approval, Outcome

RUNS = 5
PER_RUN = 30


def _same_project(run_dir: Path, root: Path) -> bool:
    snap = snapshot.load(run_dir)
    try:
        return snap is not None and Path(snap.root).resolve() == root.resolve()
    except OSError:
        return False


def earlier_runs(attack_dir: Path, root: Path) -> list[Path]:
    """The latest RUNS finished runs on the same project before this one, newest first."""
    base = attack_dir.parent
    if not base.is_dir():
        return []
    found = []
    for d in base.iterdir():
        if d.resolve() == attack_dir.resolve() or not (d / LEDGER_FILE).is_file() or not _same_project(d, root):
            continue
        try:
            found.append(((d / LEDGER_FILE).stat().st_mtime, d))
        except OSError:
            continue
    return [d for _, d in sorted(found, reverse=True)[:RUNS]]


def build(attack_dir: Path, root: Path) -> list[dict[str, Any]]:
    out = []
    for d in earlier_runs(attack_dir, root):
        try:
            run = Ledger.load(d).run
        except (OSError, ValueError):
            continue
        if run.status == "running":
            continue
        proven, held = [], []
        for s in run.steps:
            if s.control_for is not None or s.approval not in (Approval.APPROVED, Approval.AUTO):
                continue
            if s.outcome is Outcome.SUCCEEDED:
                proven.append({"target": s.target, "owasp": s.owasp, "summary": s.summary[:200],
                               "evidence": s.proof.evidence[:200] if s.proof else ""})  # fmt: skip
            elif s.outcome in (Outcome.FAILED, Outcome.UNCONFIRMED):
                held.append({"target": s.target, "owasp": s.owasp, "tried": s.summary[:200]})
        out.append({"run": run.id, "stale": not snapshot.status(snapshot.load(d))["current"],
                    "proven": proven[:PER_RUN], "held": held[:PER_RUN]})  # fmt: skip
    return out
