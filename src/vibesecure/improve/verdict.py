"""Ship's verdict rule (step 6): code's floor, the agent's checked blockers on top, the person's dismissals and rotation
marks (docs/decisions.md, 2026-11-20).

- **No-go (the rule, cannot be dismissed):** an open critical or high Scan finding, anything the red team proved, or a
  failed checklist item that blocks.
- **Not ready to call:** otherwise, if a phase has not run or ran on older code, or a blocking item this run could have
  checked was left not checked (option B: an item whose every method needs a deployed URL or Supabase key that was not
  given is excused, and the verdict is then "repository only").
- **No-go (agent):** otherwise, if a blocking agent concern stands (not dismissed by the person).
- **Go:** otherwise. Medium findings and Evaluate failures are warnings and never change it.

The person's dismissals and rotation marks live in the scan folder's `ship/` (per project, so they carry over to the next
run); writing them is a strict write from the app (cli/app_server.py), done here.
"""

from __future__ import annotations

import json
from collections.abc import Collection
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from vibesecure.cache import snapshot
from vibesecure.improve.checklist import BY_ID
from vibesecure.improve.words import count
from vibesecure.schema.ship import (
    AgentConcern,
    Dismissal,
    How,
    ItemResult,
    ItemState,
    PhaseState,
    PhaseStatus,
    RotationMark,
    ShipVerdict,
    Verdict,
)

FOLDER = "ship"
DISMISSALS = "dismissals.json"
ROTATIONS = "rotations.json"
BLOCKING = ("critical", "high")


def needs_input(item: str, url_given: bool, supabase_given: bool) -> bool:
    """True when every way this item is checked needs an input this run did not have."""
    missing = {How.URL} if not url_given else set()
    if not supabase_given:
        missing.add(How.SUPABASE)
    return all(h in missing for h in BY_ID[item].how)


def decide(items: list[ItemResult], concerns: list[AgentConcern], phases: list[PhaseStatus], url_given: bool,
           supabase_given: bool) -> ShipVerdict:  # fmt: skip
    rule = [f"{r.item}: {r.reason}" for r in items if r.state is ItemState.FAILED and r.blocks]
    for p in phases:
        if p.state is PhaseState.CURRENT:
            rule += [f"{p.phase}: {b}" for b in p.blockers]
    warnings = [f"{r.item}: {r.reason}" for r in items if r.state is ItemState.FAILED and not r.blocks]
    warnings += [f"{p.phase}: {w}" for p in phases if p.state is PhaseState.CURRENT for w in p.warnings]

    not_ready, excused = [], []
    for p in phases:
        if p.state is not PhaseState.CURRENT:
            not_ready.append(f"{p.phase}: {'has not run' if p.state is PhaseState.NOT_RUN else 'ran on older code; run it again'}")
    for r in items:
        if r.state is not ItemState.NOT_CHECKED:
            continue
        if needs_input(r.item, url_given, supabase_given):
            excused.append(f"{r.item}: needs the deployed URL" if How.URL in BY_ID[r.item].how else f"{r.item}: needs the Supabase URL and key")
        elif BY_ID[r.item].severity.value != "warns":  # blocks, or blocks_if: an unknown condition errs toward blocking
            not_ready.append(f"{r.item}: not checked ({r.reason})")
    standing = [c.id for c in concerns if c.blocking and c.dismissed is None]

    if rule:
        verdict = Verdict.NO_GO
    elif not_ready:
        verdict = Verdict.NOT_READY
    elif standing:
        verdict = Verdict.NO_GO_AGENT
    else:
        verdict = Verdict.GO
    return ShipVerdict(verdict=verdict, repository_only=not url_given, rule_blockers=rule, agent_blockers=standing,
                       not_checked=[*not_ready, *excused], warnings=warnings, phases=phases)  # fmt: skip


# --- the other phases --------------------------------------------------------------------------------------------


def _state(folder: Path) -> PhaseState:
    return PhaseState.CURRENT if snapshot.status(snapshot.load(folder))["current"] else PhaseState.OUT_OF_DATE


def scan_phase(out_dir: Path) -> PhaseStatus:
    try:
        rep = json.loads((out_dir / "report.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return PhaseStatus(phase="scan", state=PhaseState.NOT_RUN)
    blockers, warnings = [], []
    for f in rep.get("findings") or []:
        sev, title = str(f.get("severity")), str(f.get("title") or f.get("check_id") or "a finding")
        where = (f.get("evidence") or {}).get("file") or ""
        if sev in BLOCKING:
            blockers.append(f"{sev}: {title} ({where})")
        elif sev == "medium":
            warnings.append(f"medium: {title} ({where})")
    return PhaseStatus(phase="scan", state=_state(out_dir), run=out_dir.name, blockers=blockers, warnings=warnings)


def latest_attack(repo: Path, attack_dirs: Collection[Path]) -> Path | None:
    """The folder of the newest red team run whose snapshot is of this repository."""
    best: tuple[float, Path] | None = None
    for d in attack_dirs:
        snap = snapshot.load(d)
        if snap is None or Path(snap.root).resolve() != repo.resolve():
            continue
        try:
            t = (d / snapshot.FILE).stat().st_mtime
        except OSError:
            continue
        if best is None or t > best[0]:
            best = (t, d)
    return best[1] if best else None


def red_team_phase(repo: Path, attack_dirs: Collection[Path]) -> PhaseStatus:
    """The newest finished red team run whose snapshot is of this repository."""
    from vibesecure.attack.coverage import counts, coverage_table
    from vibesecure.attack.ledger import Ledger

    folder = latest_attack(repo, attack_dirs)
    if folder is None:
        return PhaseStatus(phase="red_team", state=PhaseState.NOT_RUN)
    try:
        run = Ledger.load(folder).run
    except (OSError, ValueError):
        return PhaseStatus(phase="red_team", state=PhaseState.NOT_RUN)
    if run.status == "running":
        return PhaseStatus(phase="red_team", state=PhaseState.NOT_RUN, run=run.id)
    proven = counts(coverage_table(run)).get("proven", 0)
    blockers = [f"the red team proved {proven} weakness(es) against the running app"] if proven else []
    return PhaseStatus(phase="red_team", state=_state(folder), run=run.id, blockers=blockers)


def evaluate_phase(out_dir: Path) -> PhaseStatus:
    runs = out_dir / "evaluate" / "runs"
    latest = max((d for d in runs.iterdir() if d.is_dir()), key=lambda d: d.name, default=None) if runs.is_dir() else None
    if latest is None:
        return PhaseStatus(phase="evaluate", state=PhaseState.NOT_RUN)
    try:
        res = json.loads((latest / "result.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return PhaseStatus(phase="evaluate", state=PhaseState.NOT_RUN, run=latest.name)
    failed = int((res.get("totals") or {}).get("fail") or 0)
    warnings = [f"{count(failed, 'test case')} failed ({res.get('pass_rate')}% passed)"] if failed else []
    return PhaseStatus(phase="evaluate", state=_state(latest), run=latest.name, warnings=warnings)


# --- the person's writes: dismissing an agent blocker, marking a key rotated ------------------------------------------


def _read(path: Path) -> dict[str, Any]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def _now() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds")


def dismissals(out_dir: Path) -> dict[str, Dismissal]:
    out = {}
    for cid, d in _read(out_dir / FOLDER / DISMISSALS).items():
        try:
            out[cid] = Dismissal.model_validate(d)
        except ValueError:
            continue
    return out


def dismiss(out_dir: Path, concern_id: str, reason: str) -> Dismissal:
    """Save the person's reason for dismissing one agent blocker. Code checks the concern is a blocking one before this
    is called; the reason is required and kept as written (shown back as the person's words, never sent to an agent)."""
    reason = reason.strip()
    if not reason:
        raise ValueError("say why this blocker does not apply")
    path = out_dir / FOLDER / DISMISSALS
    path.parent.mkdir(parents=True, exist_ok=True)
    data = _read(path)
    d = Dismissal(reason=reason[:1000], at=_now())
    data[concern_id] = d.model_dump()
    path.write_text(json.dumps(data, indent=1), encoding="utf-8")
    return d


def apply_dismissals(concerns: list[AgentConcern], saved: dict[str, Dismissal]) -> list[AgentConcern]:
    return [c.model_copy(update={"dismissed": saved[c.id]}) if c.blocking and c.id in saved else c for c in concerns]


def rotation_marks(out_dir: Path) -> list[RotationMark]:
    out = []
    for fp, at in _read(out_dir / FOLDER / ROTATIONS).items():
        try:
            out.append(RotationMark(fingerprint=fp, at=str(at)))
        except ValueError:
            continue
    return out


def mark_rotated(out_dir: Path, fingerprint: str) -> RotationMark:
    """Record that the key behind one Gitleaks history finding (its stable id, never the key) was rotated."""
    path = out_dir / FOLDER / ROTATIONS
    path.parent.mkdir(parents=True, exist_ok=True)
    data = _read(path)
    mark = RotationMark(fingerprint=fingerprint, at=_now())
    data[fingerprint] = mark.at
    path.write_text(json.dumps(data, indent=1), encoding="utf-8")
    return mark
