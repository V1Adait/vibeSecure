"""One Posture run: `vibesecure posture <scan out>` (docs/decisions.md, 2026-11-25).

Posture starts only when Ship has run on the current code; every other phase is optional, and the controls it would have
settled stay unknown. Code builds the scorecard from the saved results of the other phases (scorecard.py); the person's
Claude Code (Sonnet 5.5, locked down like Ship's run) orders the roadmap within code's tiers and code checks it
(roadmap.py). Both are saved, with a snapshot of the code, under `<scan out>/posture/runs/<id>/`. A saved run is shown as it was; the snapshot says
whether the code has changed since. Nothing in the repository is run.
"""

from __future__ import annotations

import json
import re
import sys
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

from vibesecure.cache import snapshot
from vibesecure.cli import agent_runner
from vibesecure.improve import agent, aibom, history, roadmap, runbook, scorecard, ship, threat_model
from vibesecure.improve import code_checks
from vibesecure.improve.controls import BY_CONTROL
from vibesecure.l0.coverage import list_files
from vibesecure.l2.prepare import REDACTED
from vibesecure.l2.verify import Repo as QuoteRepo
from vibesecure.schema.posture import AIBOM, Roadmap, Runbook, Scorecard, Source, ThreatModel
from vibesecure.schema.ship import PhaseState

FOLDER = "posture"
RUNS = "runs"
RESULT = "result.json"
CYCLONEDX = "aibom.cdx.json"  # the AI-BOM as CycloneDX 1.6, the file the app's Download button serves
_RUN_ID = re.compile(r"^\d{8}-\d{6}(-\d+)?$")


class PostureError(ValueError):
    pass


def _new_folder(out_dir: Path) -> Path:
    base = out_dir / FOLDER / RUNS
    stamp = time.strftime("%Y%m%d-%H%M%S")
    folder, n = base / stamp, 1
    while folder.exists():
        n += 1
        folder = base / f"{stamp}-{n}"
    folder.mkdir(parents=True)
    return folder


def ready(card: Scorecard) -> str | None:
    """Why Posture cannot start, or None. It needs a Ship run on the current code (2026-11-25, option B)."""
    state = next((s.state for s in card.sources if s.source is Source.SHIP), PhaseState.NOT_RUN)
    if state is PhaseState.NOT_RUN:
        return "Ship has not run on this scan: run Ship first (vibesecure ship <scan out>)"
    if state is PhaseState.OUT_OF_DATE:
        return "Ship ran on older code: run Ship again first"
    return None


def runs(out_dir: Path) -> list[str]:
    base = out_dir / FOLDER / RUNS
    if not base.is_dir():
        return []
    return sorted((d.name for d in base.iterdir() if _RUN_ID.match(d.name) and (d / RESULT).is_file()), reverse=True)


def run(out_dir: Path, cache_dir: Path | None = None,
        say: Callable[[str], None] = lambda s: print(s, file=sys.stderr, flush=True), exe: str | None = None,
        agent_args: tuple[str, ...] | None = None, use_agent: bool | None = None) -> dict[str, Any]:  # fmt: skip
    """Build the scorecard of a finished scan, order its roadmap, and save both. Raises PostureError when Ship has not
    run on the current code. `exe`, `agent_args` and `use_agent` are for tests."""
    started = time.monotonic()
    out_dir = out_dir.resolve()
    card = scorecard.build(out_dir, cache_dir)
    why = ready(card)
    if why:
        raise PostureError(why)
    try:
        repo, _, _, denied = ship._scan_inputs(out_dir)
    except ship.ShipError as exc:
        raise PostureError(str(exc)) from exc
    previous = runs(out_dir)
    folder = _new_folder(out_dir)
    snapshot.record(folder, repo)

    plan: Roadmap = roadmap.by_code(card)
    try:
        inventory = json.loads((out_dir / ".cache" / "scan.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        inventory = {}
    bom: AIBOM = aibom.from_code(repo, inventory if isinstance(inventory, dict) else {})
    ship_runs = ship.runs(out_dir)
    ship_view = ship.view(out_dir, ship_runs[0], cache_dir) if ship_runs else None
    ship_items = {r["item"]: r for r in (ship_view or {}).get("items") or []}
    ship_folder = out_dir / ship.rule.FOLDER / ship.RUNS / ship_runs[0] if ship_runs else None
    try:
        report = json.loads((out_dir / "report.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        report = None
    tm: ThreatModel = threat_model.from_code(out_dir, inventory if isinstance(inventory, dict) else {}, report if isinstance(report, dict) else None)
    # the scan's AI-route classification (2026-11-25): run on demand in a real run; tests with a stand-in only read one
    from vibesecure.attack import routes as ai_routes

    tm = threat_model.with_routes(tm, ai_routes.ensure(out_dir, say=say) if use_agent is None and exe is None else ai_routes.current(out_dir))
    book: Runbook = runbook.from_code(code_checks.Repo(repo, list_files(repo)), runbook.leaks_from_ship(ship_folder), ship_items)
    agent_status, usage = "not run: Claude Code was not found", dict[str, Any]()
    if use_agent if use_agent is not None else agent_runner.available("claude-code"):
        ctx = {"roadmap": roadmap.context(card), "aibom": aibom.context(bom), "runbook": runbook.context(book, bom),
               "threat_model": threat_model.context(tm)}
        answers, outcome, usage = agent.run_posture(folder / "agent", repo, denied, ctx, say=say, exe=exe, args=agent_args)
        redacted = out_dir / "review" / REDACTED
        quotes = QuoteRepo(repo, denied, redacted if redacted.is_dir() else None)
        if plan.steps:
            plan = roadmap.check(answers.get("roadmap"), card, quotes)
        bom = aibom.check(answers.get("aibom"), bom, quotes)
        book = runbook.check(answers.get("runbook"), book, quotes)
        tm = threat_model.check(answers.get("threat_model"), tm, quotes)
        agent_status = "error: " + str(outcome.get("error"))[:300] if "error" in outcome else "done"
    result = {"id": folder.name, "project": repo.name, "previous": previous[0] if previous else None,
              "scorecard": card.model_dump(mode="json"), "roadmap": plan.model_dump(mode="json"),
              "aibom": bom.model_dump(mode="json"), "runbook": book.model_dump(mode="json"),
              "threat_model": tm.model_dump(mode="json"), "agent": agent_status, "model": agent.prompts.MODEL, "usage": usage,
              "seconds": round(time.monotonic() - started, 1)}  # fmt: skip
    (folder / RESULT).write_text(json.dumps(result, indent=1), encoding="utf-8")
    (folder / CYCLONEDX).write_text(json.dumps(aibom.cyclonedx(bom, repo.name), indent=1), encoding="utf-8")
    s = card.score
    say(f"  posture: {s.percent}%: {s.protected} protected, {s.unprotected} unprotected, {s.unknown} unknown, "
        f"{s.not_applicable} not applicable")  # fmt: skip
    shown = view(out_dir, folder.name)
    assert shown is not None
    return shown


def overview(cache_dir: Path | None) -> list[dict[str, Any]]:
    """Every scanned project with its Posture runs, newest first, as the app's sidebar lists them (the saved score)."""
    from vibesecure.cli import runs as scan_runs

    out = []
    for r in scan_runs.list_runs(cache_dir):
        folder = Path(str(r["path"]))
        listed = []
        for rid in runs(folder):
            try:
                res = json.loads((folder / FOLDER / RUNS / rid / RESULT).read_text(encoding="utf-8"))
                score = res["scorecard"]["score"]
                listed.append({"id": rid, "score": score["percent"], "unprotected": score["unprotected"]})
            except (OSError, ValueError, KeyError, TypeError):
                continue
        out.append({"scan": r["id"], "project": r.get("repo"), "runs": listed})
    return out


def can_start(out_dir: Path, cache_dir: Path | None = None) -> str | None:
    """Why Posture cannot start on this scan now, or None (the app asks before it starts the job)."""
    return ready(scorecard.build(out_dir.resolve(), cache_dir))


def view(out_dir: Path, run_id: str) -> dict[str, Any] | None:
    """A saved run with each control's title and group, the previous run's score, and whether the code changed since.
    None when there is no such run."""
    if not _RUN_ID.match(run_id):
        return None
    folder = out_dir / FOLDER / RUNS / run_id
    try:
        res = json.loads((folder / RESULT).read_text(encoding="utf-8"))
        card = Scorecard.model_validate(res["scorecard"])
    except (OSError, ValueError, KeyError):
        return None
    before = None
    if res.get("previous") and _RUN_ID.match(str(res["previous"])):
        try:
            prev = json.loads((out_dir / FOLDER / RUNS / res["previous"] / RESULT).read_text(encoding="utf-8"))
            before = Scorecard.model_validate(prev["scorecard"])
        except (OSError, ValueError, KeyError):
            before = None
    controls = [{**r.model_dump(mode="json"), "title": BY_CONTROL[r.control].title, "group": BY_CONTROL[r.control].group.value,
                 "blocks": BY_CONTROL[r.control].blocks} for r in card.controls if r.control in BY_CONTROL]  # fmt: skip
    snap = snapshot.load(folder)
    try:
        plan = Roadmap.model_validate(res.get("roadmap") or {"steps": [], "ordered_by": "code"})
    except ValueError:
        plan = Roadmap(steps=[], ordered_by="code")
    steps = [{**s.model_dump(mode="json"), "titles": [BY_CONTROL[c].title for c in s.controls if c in BY_CONTROL]} for s in plan.steps]
    try:
        bom = AIBOM.model_validate(res.get("aibom") or {"components": []})
    except ValueError:
        bom = AIBOM(components=[])
    try:
        book = Runbook.model_validate(res.get("runbook") or {})
    except ValueError:
        book = Runbook()
    try:
        tm = ThreatModel.model_validate(res.get("threat_model") or {})
    except ValueError:
        tm = ThreatModel()
    return {**res, "scorecard": {**card.model_dump(mode="json"), "controls": controls},
            "roadmap": {**plan.model_dump(mode="json"), "steps": steps}, "aibom": bom.model_dump(mode="json"),
            "runbook": book.model_dump(mode="json"), "threat_model": tm.model_dump(mode="json"), "has_cyclonedx": (folder / CYCLONEDX).is_file(),
            "previous_score": before.score.percent if before else None, "since": history.compare(card, before),
            "scores": scores(out_dir, run_id),
            "current": bool(snapshot.status(snap)["current"]) if snap else False}  # fmt: skip


def scores(out_dir: Path, up_to: str) -> list[dict[str, Any]]:
    """Every run's score up to and including `up_to`, oldest first (the trend on the run's page)."""
    out = []
    for rid in sorted(r for r in runs(out_dir) if r <= up_to):
        try:
            res = json.loads((out_dir / FOLDER / RUNS / rid / RESULT).read_text(encoding="utf-8"))
            out.append({"id": rid, "percent": res["scorecard"]["score"]["percent"]})
        except (OSError, ValueError, KeyError, TypeError):
            continue
    return out
