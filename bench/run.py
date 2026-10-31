"""`bench run`: scan the chosen corpus entries, a few at a time, and record time and cost.

Each scan runs `vibesecure scan` as a separate process on the unpacked pre-fix source, into its
own output folder under the bench work folder. The model key, if any, comes from the environment
the harness was started with (`uv run --env-file .env python -m bench run ...`); the harness never
reads it.

Cold or warm: a scan's model answers are cached in its output folder (`cache/`). A cold run starts
with an empty output folder; `--warm-from RUN` copies that run's cache for the same entry first.
Scanner binaries and their databases live in vibesecure's own cache folder and are shared either
way; that is stated in every run record.
"""

import json
import shutil
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

from bench.corpus import Entry, source_dir, work_dir

MODES = {"core": ["--core"], "old": []}
SCAN = "import sys; from vibesecure.cli.main import main; sys.exit(main(sys.argv[1:]))"


def runs_dir(root: Path | None = None) -> Path:
    return (root or work_dir()) / "runs"


def run_dir(run_id: str, root: Path | None = None) -> Path:
    return runs_dir(root) / run_id


def scan_command(mode: str, src: Path, out: Path, max_cost: float, extra: list[str]) -> list[str]:
    return [sys.executable, "-c", SCAN, "scan", str(src), "--out", str(out), "--max-cost", str(max_cost), *MODES[mode], *extra]


def _stats(mode: str, out: Path) -> dict[str, object]:
    """Time and cost per stage, as the scan itself wrote them."""
    try:
        if mode == "core":
            doc = json.loads((out / "core-report.json").read_text(encoding="utf-8"))
            return {"cost_usd": doc["cost"]["total_usd"], "stages": doc["stages"]}
        doc = json.loads((out / "run-stats.json").read_text(encoding="utf-8"))
        return {"cost_usd": doc.get("total_cost_usd"), "stages": {"seconds": doc.get("seconds"), "l1_cost_usd": doc.get("l1_cost_usd")}}
    except (OSError, ValueError, KeyError) as exc:
        return {"error": f"no stats: {exc}"}


def scan_one(entry: Entry, mode: str, rdir: Path, max_cost: float, warm_from: Path | None, extra: list[str], root: Path | None) -> dict[str, object]:
    src = source_dir(entry.repo, entry.pre_fix_commit, root)
    out = rdir / entry.id
    rec: dict[str, object] = {"entry": entry.id, "source": str(src)}
    if not src.is_dir():
        return rec | {"exit": None, "error": "not fetched: run `bench fetch` first"}
    out.mkdir(parents=True)
    warm = warm_from is not None and (warm_from / entry.id / "cache").is_dir()
    if warm:
        shutil.copytree(warm_from / entry.id / "cache", out / "cache")  # type: ignore[operator]
    start = time.monotonic()
    with (out / "scan.log").open("w", encoding="utf-8") as log:
        try:
            proc = subprocess.run(scan_command(mode, src, out, max_cost, extra), stdout=log, stderr=subprocess.STDOUT, timeout=3600)
            code: int | None = proc.returncode
        except subprocess.TimeoutExpired:
            code = None
    # exit codes: 0 clean, 1 findings; anything else (or a timeout) means the scan did not finish
    return rec | {"exit": code, "seconds": round(time.monotonic() - start, 1), "cache": "warm" if warm else "cold", **_stats(mode, out)}


def run(entries: list[Entry], mode: str, run_id: str, *, jobs: int = 3, max_cost: float = 2.0, warm_from: str | None = None,
        note: str = "", extra: list[str] | None = None, root: Path | None = None, split: str = "") -> Path:
    if mode not in MODES:
        raise ValueError(f"unknown mode {mode!r}; one of {sorted(MODES)}")
    rdir = run_dir(run_id, root)
    if rdir.exists():
        raise FileExistsError(f"run {run_id} already exists: {rdir}")
    rdir.mkdir(parents=True)
    warm = run_dir(warm_from, root) if warm_from else None
    started = time.strftime("%Y-%m-%dT%H:%M:%S")
    with ThreadPoolExecutor(max_workers=max(1, jobs)) as pool:
        records = list(pool.map(lambda e: scan_one(e, mode, rdir, max_cost, warm, extra or [], root), entries))
    meta = {
        "run": run_id, "mode": mode, "split": split, "started": started, "note": note, "jobs": jobs, "max_cost_usd": max_cost,
        "warm_from": warm_from, "shared_caches": "scanner binaries and databases are shared between runs",
        "entries": records,
    }
    (rdir / "run.json").write_text(json.dumps(meta, indent=1), encoding="utf-8")
    return rdir


def load_run(run_id: str, root: Path | None = None) -> dict[str, Any]:
    data: dict[str, Any] = json.loads((run_dir(run_id, root) / "run.json").read_text(encoding="utf-8"))
    return data
