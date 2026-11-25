"""One Posture run: `vibesecure posture <scan out>` (docs/decisions.md, 2026-11-25).

Posture starts only when Ship has run on the current code; every other phase is optional, and the controls it would have
settled stay unknown. Code builds the scorecard from the saved results of the other phases (scorecard.py) and saves it,
with a snapshot of the code, under `<scan out>/posture/runs/<id>/`. A saved run is shown as it was; the snapshot says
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
from vibesecure.improve import scorecard
from vibesecure.improve.controls import BY_CONTROL
from vibesecure.schema.posture import Scorecard, Source
from vibesecure.schema.ship import PhaseState

FOLDER = "posture"
RUNS = "runs"
RESULT = "result.json"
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
        say: Callable[[str], None] = lambda s: print(s, file=sys.stderr, flush=True)) -> dict[str, Any]:  # fmt: skip
    """Build the scorecard of a finished scan and save it. Raises PostureError when Ship has not run on the current code."""
    out_dir = out_dir.resolve()
    card = scorecard.build(out_dir, cache_dir)
    why = ready(card)
    if why:
        raise PostureError(why)
    snap = snapshot.load(out_dir)
    if snap is None:
        raise PostureError(f"{out_dir} is not a finished scan: scan the project first")
    previous = runs(out_dir)
    folder = _new_folder(out_dir)
    snapshot.record(folder, Path(snap.root))
    result = {"id": folder.name, "project": Path(snap.root).name, "previous": previous[0] if previous else None,
              "scorecard": card.model_dump(mode="json")}  # fmt: skip
    (folder / RESULT).write_text(json.dumps(result, indent=1), encoding="utf-8")
    s = card.score
    say(f"  posture: {s.percent}%: {s.protected} protected, {s.unprotected} unprotected, {s.unknown} unknown, "
        f"{s.not_applicable} not applicable")  # fmt: skip
    shown = view(out_dir, folder.name)
    assert shown is not None
    return shown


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
    return {**res, "scorecard": {**card.model_dump(mode="json"), "controls": controls},
            "previous_score": before.score.percent if before else None,
            "current": bool(snapshot.status(snap)["current"]) if snap else False}  # fmt: skip
