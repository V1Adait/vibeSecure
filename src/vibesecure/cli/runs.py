"""The list of finished scans (`runs.json` in the cache folder) that the local app's Reports view reads.

Every scan adds one entry, wherever its `--out` folder is. An entry holds only the folder, the repo's name and the verdict's
numbers; the files themselves stay where the scan wrote them. A folder that has been deleted is dropped when the list is read.
Writing the list never makes a scan fail: it is a convenience, not part of the result.
"""

import hashlib
import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from vibesecure.cache.content_hash_cache import default_cache_dir
from vibesecure.report.json_report import GRAPH_FILE, REPORT_FILE

RUNS_FILE = "runs.json"
MAX_RUNS = 200


def run_id(out_dir: Path) -> str:
    """A short stable id for a scan folder. The app addresses runs by this id, never by a path from the browser."""
    return hashlib.sha256(str(out_dir.resolve()).encode("utf-8")).hexdigest()[:12]


def _runs_path(cache_dir: Path | None) -> Path:
    return (cache_dir or default_cache_dir()) / RUNS_FILE


def _load(path: Path) -> list[dict[str, Any]]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return []
    return [r for r in data if isinstance(r, dict) and isinstance(r.get("id"), str)] if isinstance(data, list) else []


def record_run(out_dir: Path, target: Path, status: str, text: str, counts: dict[str, int], cache_dir: Path | None = None) -> None:
    """Add (or replace) the entry for this scan folder, newest first."""
    entry = {
        "id": run_id(out_dir), "path": str(out_dir.resolve()), "repo": target.name or str(target), "target": str(target),
        "date": datetime.now(timezone.utc).isoformat(timespec="seconds"), "status": status, "text": text, "counts": counts,
    }
    path = _runs_path(cache_dir)
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        kept = [r for r in _load(path) if r["id"] != entry["id"]]
        tmp = path.with_suffix(".tmp")
        tmp.write_text(json.dumps([entry, *kept][:MAX_RUNS], indent=1), encoding="utf-8")
        os.replace(tmp, path)  # one rename, so a reader never sees half a file
    except OSError:
        return


def list_runs(cache_dir: Path | None = None) -> list[dict[str, Any]]:
    """The recorded scans whose folder still holds a scan, newest first."""
    return [r for r in _load(_runs_path(cache_dir)) if (Path(str(r.get("path", ""))) / REPORT_FILE).is_file() or (Path(str(r.get("path", ""))) / GRAPH_FILE).is_file()]


def find_run(rid: str, cache_dir: Path | None = None) -> dict[str, Any] | None:
    return next((r for r in list_runs(cache_dir) if r["id"] == rid), None)
