"""Work the app starts for the person: a scan, writing Evaluate's test cases, and an Evaluate run. Each one is our own
CLI run as a child process (`python -m vibesecure ...`), the exact command the person could type, so no logic lives
only in the app (one engine, every front door wraps it). The app keeps the job's output while it runs and shows it.

A job lives in the app's process, like a live red team session: closing the app stops it. One scan and one Evaluate
or Ship job run at a time; they would compete for the person's Claude Code and, for Evaluate, the target app.
"""

from __future__ import annotations

import hashlib
import os
import re
import signal
import subprocess
import sys
import threading
from collections import deque
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from vibesecure.cache.content_hash_cache import default_cache_dir
from vibesecure.cli.agent_runner import SCRUBBED_ENV

KINDS = ("scan", "evaluate-generate", "evaluate-run", "ship", "posture")
MAX_LINES = 400  # output lines kept per job; the scan's files hold everything else
URL_RE = re.compile(r"^https?://[^\s/]+", re.IGNORECASE)


class JobError(ValueError):
    pass


def scan_folder(cache_dir: Path | None, target: Path) -> Path:
    """Where the app writes a project's scan: one folder per project (by its path), so a rescan replaces that project's
    scan and never another's. Always under our cache folder, never inside the scanned repository."""
    digest = hashlib.sha256(str(target).encode("utf-8")).hexdigest()[:8]
    name = re.sub(r"[^A-Za-z0-9._-]+", "_", target.name) or "project"
    return (cache_dir or default_cache_dir()) / "scans" / f"{name}-{digest}"


class Job:
    def __init__(self, kind: str, label: str, argv: list[str], scan: str | None, proc: subprocess.Popen[str]) -> None:
        self.id = f"{datetime.now():%Y%m%d-%H%M%S-%f}"
        self.kind, self.label, self.argv, self.scan = kind, label, argv, scan
        self.started = datetime.now(UTC).isoformat(timespec="seconds")
        self.proc = proc
        self.lines: deque[str] = deque(maxlen=MAX_LINES)
        self.stopped = False
        self.code: int | None = None
        self.reader = threading.Thread(target=self._read, daemon=True)
        self.reader.start()

    def _read(self) -> None:
        assert self.proc.stdout is not None
        for line in self.proc.stdout:
            self.lines.append(line.rstrip("\n"))
        self.code = self.proc.wait()

    def running(self) -> bool:
        return self.code is None

    def status(self) -> str:
        if self.code is None:
            return "running"
        if self.stopped:
            return "stopped"
        # the scan exits 1 when it found something and 3 when a scanner did not run: both finished with a report
        return "done" if self.code == 0 or (self.kind in ("scan", "ship") and self.code in (1, 3)) else "failed"  # findings, no-go: a finished run

    def stop(self) -> None:
        if self.code is None:
            self.stopped = True
            try:  # the whole group: the scan's own Claude Code runs are its children
                if sys.platform == "win32":  # a console break does not reach a child without a console; taskkill /T does
                    subprocess.run(["taskkill", "/PID", str(self.proc.pid), "/T", "/F"], capture_output=True, check=True, timeout=20)
                else:
                    os.killpg(self.proc.pid, signal.SIGTERM)
            except (OSError, subprocess.SubprocessError):
                self.proc.terminate()

    def state(self) -> dict[str, Any]:
        return {"id": self.id, "kind": self.kind, "label": self.label, "scan": self.scan, "started": self.started,
                "status": self.status(), "code": self.code, "command": "vibesecure " + " ".join(self.argv), "lines": list(self.lines)}  # fmt: skip


class Jobs:
    """The app's jobs, newest first. `cmd` is the command that runs our CLI (tests pass a stand-in)."""

    def __init__(self, cmd: list[str] | None = None) -> None:
        self._lock = threading.Lock()
        self._jobs: list[Job] = []
        self.cmd = cmd or [sys.executable, "-m", "vibesecure"]

    def get(self, jid: str) -> Job | None:
        with self._lock:
            return next((j for j in self._jobs if j.id == jid), None)

    def listing(self) -> list[dict[str, Any]]:
        with self._lock:
            return [{k: v for k, v in j.state().items() if k != "lines"} for j in self._jobs]

    def start(self, kind: str, argv: list[str], label: str, scan: str | None, secret_env: dict[str, str] | None = None) -> Job:
        """`secret_env` reaches the child's environment only: never its arguments, which the page shows."""
        group = "scan" if kind == "scan" else "evaluate"
        with self._lock:
            if any(j.running() and (j.kind == "scan") == (group == "scan") for j in self._jobs):
                raise JobError(f"a {'scan' if group == 'scan' else 'Evaluate job'} is already running; wait for it or stop it")
            env = {k: v for k, v in os.environ.items() if k not in SCRUBBED_ENV}
            env["PYTHONUNBUFFERED"] = "1"  # so its lines arrive as they are printed
            env.update(secret_env or {})
            proc = subprocess.Popen(
                [*self.cmd, *argv], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, env=env,
                encoding="utf-8", errors="replace", **_group(),
            )  # fmt: skip
            job = Job(kind, label, argv, scan, proc)
            self._jobs.insert(0, job)
            del self._jobs[50:]
            return job

    def stop_all(self) -> None:
        with self._lock:
            jobs = list(self._jobs)
        for j in jobs:
            j.stop()
        for j in jobs:
            j.reader.join(timeout=10)


def _group() -> dict[str, Any]:
    """Start the job in its own process group, so stopping it reaches the agents it started."""
    if sys.platform == "win32":
        return {"creationflags": subprocess.CREATE_NEW_PROCESS_GROUP}
    return {"start_new_session": True}


def scan_argv(cache_dir: Path | None, path: object) -> tuple[list[str], str]:
    """The `vibesecure scan` command for a folder the person typed, and a label. Refuses anything but an existing folder
    outside our own cache (the scan itself also refuses to write inside the repository)."""
    if not isinstance(path, str) or not path.strip():
        raise JobError("give the folder of the project to scan")
    target = Path(path.strip().strip('"')).expanduser()
    if not target.is_absolute():
        raise JobError("give the project folder's full path")
    target = target.resolve()
    if not target.is_dir():
        raise JobError("that folder does not exist on this machine")
    cache = (cache_dir or default_cache_dir()).resolve()
    if target == cache or cache in target.parents or target in cache.parents:
        raise JobError("that folder holds VibeSecure's own files; pick the project's folder")
    out = scan_folder(cache_dir, target)
    return ["scan", str(target), "--out", str(out)], target.name or str(target)


def target_url(url: object) -> str:
    if not isinstance(url, str) or not URL_RE.match(url.strip()):
        raise JobError("the target must be an http(s) URL of the app you are running")
    return url.strip()
