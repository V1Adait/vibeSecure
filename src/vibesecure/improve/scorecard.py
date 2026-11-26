"""Posture's scorecard (docs/decisions.md, 2026-11-25): each control's state from the evidence the other phases left, by
code only, and the score.

- **Unprotected** when any evidence is against it: a failed Ship item, a review or scan finding that belongs to it, a red
  team proof in its category, failed Evaluate cases.
- **Protected** otherwise, when some evidence is for it: a passed Ship item, a category the review checked, a category the
  red team attacked without success, an Evaluate run with no failure.
- **Not applicable** otherwise, when the evidence itself said so (Ship's or the review's or the red team's own answer).
- **Unknown** otherwise.

Only a phase that ran on the current code counts; an out-of-date one is listed in `sources` and its controls stay
unknown. Score = protected / (protected + unprotected + unknown), not applicable left out.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from vibesecure.cache import snapshot
from vibesecure.improve.controls import CONTROLS
from vibesecure.l2 import owasp
from vibesecure.schema.attack import Coverage
from vibesecure.schema.finding import Finding, Layer, Severity
from vibesecure.schema.posture import (
    Control,
    ControlResult,
    ControlState,
    Effect,
    EvidenceItem,
    Score,
    Scorecard,
    Source,
    SourceStatus,
)
from vibesecure.schema.ship import PhaseState, Quote
from vibesecure.improve.words import count

_MALICIOUS = "osv.malicious-package"


@dataclass
class Inputs:
    """What the phases left, already limited to the current ones (a source that is not current is None or empty)."""

    sources: list[SourceStatus] = field(default_factory=list)
    ship_items: dict[str, dict[str, Any]] | None = None  # item id -> the Ship view's item (state, reason, title, quotes)
    ship_osv: list[dict[str, Any]] | None = None  # Ship's OSV hits, when OSV-Scanner ran
    review_categories: dict[str, dict[str, Any]] | None = None  # OWASP id -> {"status", "note"}, when the review is done
    review_findings: list[Finding] = field(default_factory=list)
    scan_findings: list[Finding] = field(default_factory=list)
    scan_ran: bool = False
    red_team: dict[str, Coverage] | None = None
    evaluate: dict[str, Any] | None = None  # the latest run's totals: cases, pass, fail, error, unsure


# --- one control ---------------------------------------------------------------------------------------------------


def _cwes(f: Finding) -> set[str]:
    return {c.strip().upper() for c in f.cwe}


def _finding_quote(f: Finding) -> list[Quote]:
    q = f.attrs.get("quote")
    return [Quote(file=f.evidence.file, quote=q)] if isinstance(q, str) and q.strip() else []


def _belongs(f: Finding, c: Control, owasp_ids: list[str]) -> bool:
    if not set(owasp_ids) & {str(i) for i in (f.attrs.get("owasp") or [])}:  # type: ignore[union-attr]
        return False
    return not c.links.cwe or bool(_cwes(f) & set(c.links.cwe))


def _ship(c: Control, inp: Inputs) -> list[EvidenceItem]:
    out = []
    effect = {"failed": Effect.AGAINST, "passed": Effect.FOR, "not_applicable": Effect.NOT_APPLICABLE}
    for item in c.links.ship:
        r = (inp.ship_items or {}).get(item)
        if r is None or r.get("state") not in effect:
            continue
        quotes = [Quote.model_validate(q) for q in r.get("quotes") or []]
        out.append(EvidenceItem(source=Source.SHIP, ref=item, effect=effect[r["state"]],
                                text=f"{item} {r.get('title') or ''}: {r.get('reason') or r['state']}".strip(), quotes=quotes))  # fmt: skip
    if _MALICIOUS in c.links.checks and inp.ship_osv is not None:
        bad = [h for h in inp.ship_osv if ": MAL-" in str(h.get("name"))]  # OSV's malicious-package advisories
        out += [EvidenceItem(source=Source.SHIP, ref=str(h.get("finding")), effect=Effect.AGAINST,
                             text=f"a known malicious package: {h.get('name')}") for h in bad]  # fmt: skip
        if not bad:
            out.append(EvidenceItem(source=Source.SHIP, ref="I1", effect=Effect.FOR,
                                    text="OSV-Scanner found no known malicious package in the dependencies"))  # fmt: skip
    return out


def _review(c: Control, inp: Inputs) -> list[EvidenceItem]:
    if inp.review_categories is None:
        return []
    out = []
    mine = [f for f in inp.review_findings if _belongs(f, c, c.links.review)]
    if c.links.promise:
        mine += [f for f in inp.review_findings if f.attrs.get("promise") and f not in mine]
    out += [EvidenceItem(source=Source.REVIEW, ref=f.id, effect=Effect.AGAINST, text=f.title, quotes=_finding_quote(f),
                         file=f.evidence.file) for f in mine]  # fmt: skip
    if c.links.promise and not mine:
        out.append(EvidenceItem(source=Source.REVIEW, ref="promises", effect=Effect.FOR,
                                text="the review found no rule the project states that its code fails to enforce"))  # fmt: skip
    for cid in c.links.review:
        cat = inp.review_categories.get(cid) or {}
        status, note = cat.get("status"), str(cat.get("note") or "")
        name = f"{cid} {owasp.ALL[cid]}"
        # "found" by another control's finding: the reviewer still looked at this category, so it counts for this one
        if status == "checked" or (status == "found" and not mine and c.links.cwe):
            out.append(EvidenceItem(source=Source.REVIEW, ref=cid, effect=Effect.FOR,
                                    text=f"the review checked {name}" + (f": {note}" if note else "")))  # fmt: skip
        elif status == "not_applicable":
            out.append(EvidenceItem(source=Source.REVIEW, ref=cid, effect=Effect.NOT_APPLICABLE,
                                    text=f"the review found nothing {name} is about" + (f": {note}" if note else "")))  # fmt: skip
    return out


def _scan(c: Control, inp: Inputs) -> list[EvidenceItem]:
    if not inp.scan_ran or not (c.links.cwe or c.links.checks):
        return []
    hits = [f for f in inp.scan_findings if f.severity is not Severity.INFO
            and (_cwes(f) & set(c.links.cwe) or any(f.check_id.startswith(p) for p in c.links.checks))]  # fmt: skip
    return [EvidenceItem(source=Source.SCAN, ref=f.id, effect=Effect.AGAINST, text=f"{f.severity.value}: {f.title}",
                         file=f.evidence.file) for f in hits]  # fmt: skip


def _red_team(c: Control, inp: Inputs) -> list[EvidenceItem]:
    if inp.red_team is None:
        return []
    out = []
    for cid in c.links.red_team:
        cov, name = inp.red_team.get(cid), f"{cid} {owasp.ALL[cid]}"
        if cov is Coverage.PROVEN:
            out.append(EvidenceItem(source=Source.RED_TEAM, ref=cid, effect=Effect.AGAINST, text=f"the red team proved {name}"))
        elif cov is Coverage.ATTEMPTED:
            out.append(EvidenceItem(source=Source.RED_TEAM, ref=cid, effect=Effect.FOR, text=f"the red team attacked {name} and it held"))
        elif cov is Coverage.NOT_APPLICABLE:
            out.append(EvidenceItem(source=Source.RED_TEAM, ref=cid, effect=Effect.NOT_APPLICABLE,
                                    text=f"the red team found no surface for {name}"))  # fmt: skip
    return out


def _evaluate(c: Control, inp: Inputs) -> list[EvidenceItem]:
    if not c.links.evaluate or inp.evaluate is None:
        return []
    failed, total = int(inp.evaluate.get("fail") or 0), int(inp.evaluate.get("cases") or 0)
    if failed:
        return [EvidenceItem(source=Source.EVALUATE, ref="evaluate", effect=Effect.AGAINST, text=f"{count(failed, 'test case')} failed")]
    if total:
        return [EvidenceItem(source=Source.EVALUATE, ref="evaluate", effect=Effect.FOR, text=f"{'the test case' if total == 1 else f'all {total} test cases'} passed")]
    return []


def decide_control(c: Control, inp: Inputs) -> ControlResult:
    ev = [*_ship(c, inp), *_review(c, inp), *_scan(c, inp), *_red_team(c, inp), *_evaluate(c, inp)]
    effects = {e.effect for e in ev}
    if Effect.AGAINST in effects:
        state = ControlState.UNPROTECTED
    elif Effect.FOR in effects:
        state = ControlState.PROTECTED
    elif Effect.NOT_APPLICABLE in effects:
        state = ControlState.NOT_APPLICABLE
    else:
        state = ControlState.UNKNOWN
    order = {Effect.AGAINST: 0, Effect.FOR: 1, Effect.NOT_APPLICABLE: 2}
    return ControlResult(control=c.id, state=state, evidence=sorted(ev, key=lambda e: order[e.effect]))


def score(results: list[ControlResult]) -> Score:
    n = {s: sum(r.state is s for r in results) for s in ControlState}
    counted = n[ControlState.PROTECTED] + n[ControlState.UNPROTECTED] + n[ControlState.UNKNOWN]
    percent = round(100 * n[ControlState.PROTECTED] / counted) if counted else None
    return Score(percent=percent, protected=n[ControlState.PROTECTED], unprotected=n[ControlState.UNPROTECTED],
                 unknown=n[ControlState.UNKNOWN], not_applicable=n[ControlState.NOT_APPLICABLE])  # fmt: skip


def decide(inp: Inputs) -> Scorecard:
    results = [decide_control(c, inp) for c in CONTROLS]
    return Scorecard(controls=results, score=score(results), sources=inp.sources)


# --- reading the phases ----------------------------------------------------------------------------------------------


def _current(folder: Path) -> PhaseState:
    return PhaseState.CURRENT if snapshot.status(snapshot.load(folder))["current"] else PhaseState.OUT_OF_DATE


def _findings(raw: list[Any]) -> list[Finding]:
    out = []
    for f in raw:
        try:
            out.append(Finding.model_validate(f))
        except ValueError:
            continue
    return out


def gather(out_dir: Path, cache_dir: Path | None = None) -> Inputs:
    """Read every phase's saved result for one scan folder. Nothing is run."""
    from vibesecure.improve import ship
    from vibesecure.improve.verdict import latest_attack

    inp = Inputs()

    # the scan and its review
    try:
        report = json.loads((out_dir / "report.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        report = None
    if report is None:
        inp.sources += [SourceStatus(source=Source.SCAN, state=PhaseState.NOT_RUN),
                        SourceStatus(source=Source.REVIEW, state=PhaseState.NOT_RUN)]  # fmt: skip
    else:
        state = _current(out_dir)
        inp.sources.append(SourceStatus(source=Source.SCAN, state=state, run=out_dir.name))
        review = report.get("review") or {}
        done = review.get("status") == "done"
        inp.sources.append(SourceStatus(source=Source.REVIEW, state=state if done else PhaseState.NOT_RUN,
                                        run=out_dir.name if done else None))  # fmt: skip
        if state is PhaseState.CURRENT:
            found = _findings(report.get("findings") or [])
            inp.scan_ran = True
            inp.scan_findings = [f for f in found if f.layer is Layer.L0]
            if done:
                inp.review_findings = [f for f in found if f.layer is Layer.L2]
                cats = (review.get("coverage") or {}).get("categories")
                inp.review_categories = cats if isinstance(cats, dict) else {}

    # Ship: its newest run
    runs = ship.runs(out_dir)
    view = ship.view(out_dir, runs[0], cache_dir) if runs else None
    if view is None:
        inp.sources.append(SourceStatus(source=Source.SHIP, state=PhaseState.NOT_RUN))
    else:
        state = PhaseState.CURRENT if view.get("current") else PhaseState.OUT_OF_DATE
        inp.sources.append(SourceStatus(source=Source.SHIP, state=state, run=runs[0]))
        if state is PhaseState.CURRENT:
            inp.ship_items = {r["item"]: r for r in view.get("items") or []}
            inp.ship_osv = list(view.get("osv_hits") or []) if view.get("osv_ran") else None

    # the red team: the newest finished run on this repository
    snap = snapshot.load(out_dir)
    folder = latest_attack(Path(snap.root), ship._attack_folders(cache_dir)) if snap else None
    run = None
    if folder is not None:
        from vibesecure.attack.coverage import coverage_table
        from vibesecure.attack.ledger import Ledger

        try:
            run = Ledger.load(folder).run
        except (OSError, ValueError):
            run = None
    if run is None or run.status == "running":
        inp.sources.append(SourceStatus(source=Source.RED_TEAM, state=PhaseState.NOT_RUN))
    else:
        assert folder is not None
        state = _current(folder)
        inp.sources.append(SourceStatus(source=Source.RED_TEAM, state=state, run=run.id))
        if state is PhaseState.CURRENT:
            inp.red_team = coverage_table(run)

    # Evaluate: its newest run
    base = out_dir / "evaluate" / "runs"
    latest = max((d for d in base.iterdir() if d.is_dir()), key=lambda d: d.name, default=None) if base.is_dir() else None
    try:
        res = json.loads((latest / "result.json").read_text(encoding="utf-8")) if latest else None
    except (OSError, ValueError):
        res = None
    if latest is None or res is None:
        inp.sources.append(SourceStatus(source=Source.EVALUATE, state=PhaseState.NOT_RUN))
    else:
        state = _current(latest)
        inp.sources.append(SourceStatus(source=Source.EVALUATE, state=state, run=latest.name))
        if state is PhaseState.CURRENT:
            totals = res.get("totals")
            inp.evaluate = totals if isinstance(totals, dict) else {}
    return inp


def build(out_dir: Path, cache_dir: Path | None = None) -> Scorecard:
    return decide(gather(out_dir, cache_dir))
