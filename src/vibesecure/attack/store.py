"""Finding and summarising red team runs on disk, for the app. Each run is a folder under the attacks directory with an
`attack.json` ledger. No model and no network; this only reads what a run already wrote.
"""

from __future__ import annotations

from datetime import datetime
from pathlib import Path
from typing import Any

from vibesecure.attack.approve import pending_steps
from vibesecure.attack.coverage import counts, coverage_table
from vibesecure.attack.ledger import LEDGER_FILE, Ledger
from vibesecure.cache.content_hash_cache import default_cache_dir
from vibesecure.l2 import owasp


def attacks_dir(cache_dir: Path | None) -> Path:
    return (cache_dir or default_cache_dir()) / "attacks"


def list_runs(cache_dir: Path | None) -> list[dict[str, Any]]:
    """Every red team run, newest first: id, target, scope, mode, status, step count and coverage counts."""
    base = attacks_dir(cache_dir)
    if not base.is_dir():
        return []
    out: list[tuple[float, dict[str, Any]]] = []
    for d in base.iterdir():
        f = d / LEDGER_FILE
        if not f.is_file():
            continue
        try:
            run = Ledger.load(d).run
            mtime = f.stat().st_mtime
        except (OSError, ValueError):
            continue
        out.append((mtime, {
            "id": run.id, "dir": str(d), "target": run.target_url, "scope": run.scope.value, "focus": run.focus,
            "mode": run.mode.value, "status": run.status, "steps": len(run.steps),
            "counts": counts(coverage_table(run)), "date": datetime.fromtimestamp(mtime).isoformat(),
        }))
    return [r for _, r in sorted(out, key=lambda x: x[0], reverse=True)]


def find_dir(cache_dir: Path | None, rid: str) -> Path | None:
    base = attacks_dir(cache_dir)
    if not base.is_dir():
        return None
    for d in base.iterdir():
        f = d / LEDGER_FILE
        if not f.is_file():
            continue
        try:
            if Ledger.load(d).run.id == rid:
                return d
        except (OSError, ValueError):
            continue
    return None


def run_detail(cache_dir: Path | None, rid: str) -> dict[str, Any] | None:
    """One run in full: its facts, the OWASP coverage table, the steps, and the actions waiting for approval."""
    d = find_dir(cache_dir, rid)
    if d is None:
        return None
    run = Ledger.load(d).run
    table = coverage_table(run)
    return {
        "id": run.id, "target": run.target_url, "scope": run.scope.value, "focus": run.focus,
        "mode": run.mode.value, "status": run.status, "counts": counts(table),
        "coverage": [{"id": c, "name": owasp.ALL[c], "status": table[c].value} for c in owasp.ALL],
        "steps": [
            {"seq": s.seq, "id": s.id, "summary": s.summary, "kind": s.kind.value, "outcome": s.outcome.value,
             "approval": s.approval.value, "owasp": [o for o in s.owasp if o in owasp.ALL], "detail": s.detail}
            for s in run.steps
        ],
        "pending": [{"id": s.id, "kind": s.kind.value, "summary": s.summary, "action": s.action[:1000]} for s in pending_steps(run, d)],
    }
