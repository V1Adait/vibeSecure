"""What a red team run had to work with (docs/decisions.md, 2026-11-26): each input stage, and whether it had input, so an
empty result never looks clean. Recorded by code at the start of a run (`stages.json` in the run's folder); whether the
target answered is read from the run's own steps, never from an extra request."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from vibesecure.schema.attack import ActionKind, AttackRun, Outcome

FILE = "stages.json"
HAD, NONE, UNAVAILABLE = "had_input", "none_found", "unavailable"


def _stage(name: str, state: str, detail: str) -> dict[str, str]:
    return {"stage": name, "state": state, "detail": detail}


def record(attack_dir: Path, scan_dir: Path | None, map_dir: Path | None, ai_routes: list[str] | None, routes_why: str | None,
           recheck: int | None) -> list[dict[str, str]]:  # fmt: skip
    """Write the run's input stages. `routes_why` says why there is no classification, when there is none."""
    stages = []
    if map_dir is not None and (map_dir / "graph.json").is_file():
        stages.append(_stage("map", HAD, "the code map from the scan"))
    else:
        stages.append(_stage("map", UNAVAILABLE, "the scan's map has not been drawn" if scan_dir else "no scanned project was chosen"))
    if ai_routes is None:
        stages.append(_stage("ai_routes", UNAVAILABLE, routes_why or "no AI-route classification"))
    elif not ai_routes:
        stages.append(_stage("ai_routes", NONE, "the classification found no AI route in the code"))
    else:
        stages.append(_stage("ai_routes", HAD, f"{_n(len(ai_routes), 'AI route')} from the code"))
    if recheck is None:
        stages.append(_stage("recheck", UNAVAILABLE if scan_dir is None else NONE,
                             "no scanned project was chosen" if scan_dir is None else "the review has no finding with an attack hypothesis"))  # fmt: skip
    elif recheck == 0:
        stages.append(_stage("recheck", NONE, "no finding's file changed since the scan, so nothing to recheck"))
    else:
        stages.append(_stage("recheck", HAD, f"{_n(recheck, 'finding')} to recheck"))
    (attack_dir / FILE).write_text(json.dumps(stages, indent=1), encoding="utf-8")
    return stages


def _n(n: int, one: str, many: str | None = None) -> str:
    return f"{n} {one if n == 1 else (many or one + 's')}"


def target(run: AttackRun) -> dict[str, str]:
    """Whether the target answered, from the run's own request and browser steps."""
    sent = [s for s in run.steps if s.kind in (ActionKind.REQUEST, ActionKind.BROWSER) and s.control_for is None]
    answered = [s for s in sent if s.outcome in (Outcome.FAILED, Outcome.SUCCEEDED, Outcome.UNCONFIRMED)]
    if answered:
        return _stage("target", HAD, f"the target answered {len(answered)} of {_n(len(sent), 'request or browser action', 'requests and browser actions')}")
    if sent:
        return _stage("target", NONE, f"none of {_n(len(sent), 'request or browser action', 'requests and browser actions')} got an answer. They were rejected, or the app did not answer")
    return _stage("target", NONE, "no request or browser action was sent to the target")


def load(attack_dir: Path | None, run: AttackRun) -> list[dict[str, str]] | None:
    """The recorded stages plus the target's, or None for a run from before stages were recorded."""
    if attack_dir is None:
        return None
    try:
        data: Any = json.loads((attack_dir / FILE).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return [*[d for d in data if isinstance(d, dict)], target(run)] if isinstance(data, list) else None
