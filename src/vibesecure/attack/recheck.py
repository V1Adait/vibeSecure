"""The red team's recheck of the scan's fixed findings (docs/decisions.md, 2026-11-19, settled 2026-11-25/26).

At the start of a red team run, code lists the scan's security-review findings that carry an attack hypothesis, and
marks each one whose file changed since the scan (from the scan's saved file hashes, cache/snapshot.py): those are the
ones someone tried to fix, and only those are rechecked. The list is saved in the run's folder (`recheck.json`), served
to the orchestrator by `get_findings` (repository text, fenced there as data), and the red team tags each step it sends
for one with its `finding` id; code refuses an id that is not on the list.

Each finding's state is decided by code from its steps (control steps never count):
- still reproduces: a step for it succeeded, which means code's control check confirmed it (attack/proof.py);
- held: steps for it ran (failed or unconfirmed) and none succeeded;
- not rechecked: its file changed, but no step for it ran;
- not fixed yet: its file has not changed since the scan.
A held recheck is never called "fixed": it shows one attack failed, not that the code is right. The scan's own report is
never changed (2026-11-26).
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from vibesecure.cache import snapshot
from vibesecure.schema.attack import Approval, AttackRun, Outcome
from vibesecure.schema.finding import Finding, Layer

FILE = "recheck.json"
MAX_FINDINGS = 100
STATES = ("still_reproduces", "held", "not_rechecked", "not_fixed_yet")


def from_scan(scan_dir: Path) -> list[dict[str, Any]] | None:
    """The review's findings with an attack hypothesis, each marked whether its file changed since the scan. None when the
    folder is not a finished scan or its review found nothing to recheck."""
    try:
        report = json.loads((scan_dir / "report.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    snap = snapshot.load(scan_dir)
    ch = snapshot.status(snap)["changes"] if snap is not None else {}
    diff: dict[str, Any] = ch if isinstance(ch, dict) else {}
    changed = set(diff.get("modified") or []) | set(diff.get("removed") or [])
    out = []
    for raw in report.get("findings") or []:
        try:
            f = Finding.model_validate(raw)
        except ValueError:
            continue
        attack = f.attrs.get("attack")
        if f.layer is not Layer.L2 or not isinstance(attack, str) or not attack.strip():
            continue
        out.append({"id": f.id, "title": f.title[:200], "severity": f.severity.value, "file": f.evidence.file,
                    "line": f.evidence.start_line, "owasp": [str(o) for o in f.attrs.get("owasp") or []],  # type: ignore[union-attr]
                    "attack": attack.strip()[:800], "changed": f.evidence.file in changed and snap is not None})  # fmt: skip
    return out[:MAX_FINDINGS] or None


def for_attack(scan_dir: Path | None, attack_dir: Path) -> int | None:
    """Save the recheck list in a red team run's folder; return how many findings are to be rechecked (file changed), or
    None when there is no list."""
    items = from_scan(scan_dir) if scan_dir is not None else None
    if items is None:
        return None
    (attack_dir / FILE).write_text(json.dumps(items, indent=1), encoding="utf-8")
    return sum(1 for i in items if i["changed"])


def load(attack_dir: Path) -> list[dict[str, Any]]:
    try:
        data = json.loads((attack_dir / FILE).read_text(encoding="utf-8"))
        return data if isinstance(data, list) else []
    except (OSError, ValueError):
        return []


def check_tag(attack_dir: Path, finding: str | None) -> None:
    """Refuse a step tagged with a finding that is not one to recheck in this run."""
    if finding is None:
        return
    if finding not in {i["id"] for i in load(attack_dir) if i.get("changed")}:
        raise ValueError(f"{finding!r} is not a finding to recheck in this run: call get_findings for the ids")


def states(run: AttackRun, items: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Each listed finding with its state and the steps behind it, still-reproducing first."""
    ran = (Outcome.FAILED, Outcome.UNCONFIRMED)
    out = []
    for i in items:
        steps = [s for s in run.steps if s.finding == i["id"] and s.control_for is None]
        if not i.get("changed"):
            state = "not_fixed_yet"
        elif any(s.outcome is Outcome.SUCCEEDED for s in steps):
            state = "still_reproduces"
        elif any(s.outcome in ran and s.approval in (Approval.APPROVED, Approval.AUTO) for s in steps):
            state = "held"
        else:
            state = "not_rechecked"
        out.append({**i, "state": state, "steps": [{"seq": s.seq, "summary": s.summary[:200], "outcome": s.outcome.value,
                                                    "detail": s.detail[:300]} for s in steps]})  # fmt: skip
    return sorted(out, key=lambda x: STATES.index(x["state"]))
