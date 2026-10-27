"""Runs the pglast worker (pg_worker.py) in a separate process: SQL text in, parse trees out as JSON."""

import json
import os
import subprocess
import sys
from collections.abc import Callable
from importlib import resources
from pathlib import Path
from typing import Any

MAX_OUTPUT_BYTES = 200_000_000
Runner = Callable[[list[str], str, float], subprocess.CompletedProcess[str]]


def _run(cmd: list[str], stdin: str, timeout: float) -> subprocess.CompletedProcess[str]:
    env = {"PATH": "", **({"SystemRoot": os.environ["SystemRoot"]} if "SystemRoot" in os.environ else {})}
    return subprocess.run(cmd, input=stdin, capture_output=True, text=True, encoding="utf-8", timeout=timeout, env=env, cwd=str(Path(cmd[-1]).parent))  # noqa: S603


def parse_sql_files(files: dict[str, str], pglast_dir: Path, timeout: float = 120.0, run: Runner = _run) -> tuple[dict[str, dict[str, Any]], str]:
    """({file: {"tree": ...} or {"error": ...}}, why nothing could be parsed)."""
    if not files:
        return {}, ""
    worker = resources.files("vibesecure.l1.sql").joinpath("pg_worker.py")
    with resources.as_file(worker) as path:
        try:
            done = run([sys.executable, "-I", str(path), str(pglast_dir)], json.dumps(files), timeout)
        except (OSError, subprocess.TimeoutExpired) as exc:
            return {}, f"the SQL parser did not run: {type(exc).__name__}"
    if done.returncode != 0 or len(done.stdout) > MAX_OUTPUT_BYTES:
        return {}, f"the SQL parser failed: {(done.stderr or '').strip().splitlines()[-1:] or ['no output']}"[:300]
    try:
        out = json.loads(done.stdout)
    except ValueError:
        return {}, "the SQL parser returned something unreadable"
    return (out, "") if isinstance(out, dict) else ({}, "the SQL parser returned something unreadable")
