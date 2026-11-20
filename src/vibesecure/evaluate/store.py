"""What the app shows of Evaluate: each scan's test cases, endpoints and runs, read from `<scan folder>/evaluate/`.
Read-only, except `confirm`, which only the person triggers (from the app's page or the CLI)."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from vibesecure.cli import runs
from vibesecure.evaluate.generate import CASES, DROPPED, FOLDER
from vibesecure.evaluate.run import RESULT, RUNS, load_set

_RUN_ID = re.compile(r"^[0-9]{8}-[0-9]{6}(-[0-9]+)?$")


def _runs(out_dir: Path) -> list[dict[str, Any]]:
    d = out_dir / FOLDER / RUNS
    rows = []
    for p in sorted(d.iterdir(), reverse=True) if d.is_dir() else []:
        try:
            r = json.loads((p / RESULT).read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        rows.append({"id": r.get("id"), "target": r.get("target"), "pass_rate": r.get("pass_rate"), "totals": r.get("totals")})
    return rows


def overview(cache_dir: Path | None) -> list[dict[str, Any]]:
    """One row per scan that has Evaluate cases, newest scan first."""
    out = []
    for scan in runs.list_runs(cache_dir):
        folder = Path(str(scan["path"]))
        try:
            s = load_set(folder)
        except (OSError, ValueError):
            continue
        out.append({
            "scan": scan["id"], "project": s.project, "date": scan.get("date"),
            "endpoints": [{"feature": e.feature, "method": e.method.value, "path": e.path, "body": e.body, "answer_path": e.answer_path,
                           "tools_path": e.tools_path, "confirmed": e.confirmed, "cases": sum(1 for c in s.cases if c.feature == e.feature)}
                          for e in s.endpoints],
            "cases": len(s.cases), "runs": _runs(folder),
        })  # fmt: skip
    return out


def cases(out_dir: Path) -> dict[str, Any]:
    s = load_set(out_dir)
    try:
        dropped = json.loads((out_dir / FOLDER / DROPPED).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        dropped = []
    return {"set": s.model_dump(mode="json"), "dropped": dropped if isinstance(dropped, list) else []}


def run_result(out_dir: Path, run_id: str) -> dict[str, Any] | None:
    if not _RUN_ID.match(run_id):  # a run id is only ever a timestamp: nothing else reaches the file system
        return None
    try:
        return dict(json.loads((out_dir / FOLDER / RUNS / run_id / RESULT).read_text(encoding="utf-8")))
    except (OSError, ValueError):
        return None


def run_dir(out_dir: Path, run_id: str) -> Path | None:
    """One run's folder, or None; the id is checked like run_result's before it reaches the file system."""
    if not _RUN_ID.match(run_id):
        return None
    d = out_dir / FOLDER / RUNS / run_id
    return d if d.is_dir() else None


def has_cases(out_dir: Path) -> bool:
    return (out_dir / FOLDER / CASES).is_file()
