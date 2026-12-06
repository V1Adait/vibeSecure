from __future__ import annotations

import json
import os
import re
import shutil
import signal
import subprocess
import sys
import threading
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from vibesecure.attack.launch import orchestrator_args, write_launch_files
from vibesecure.attack.ledger import Ledger
from vibesecure.attack.minions import SERVER
from vibesecure.attack.prompts import live_prompt
from vibesecure.attack.runner import ATTACK_TIMEOUT, _serve_command
from vibesecure.attack.store import attacks_dir
from vibesecure.cache import snapshot
from vibesecure.cli.agent_runner import SCRUBBED_ENV, ClaudeCode
from vibesecure.schema.attack import AttackMode, AttackScope

TRANSCRIPT_FILE = "live.jsonl"
MAX_MESSAGE = 4_000  # characters of one operator message
ACTIVITY_CAP = 200  # characters of one activity line
URL_RE = re.compile(r"^https?://[^\s/]+", re.IGNORECASE)


class LiveError(ValueError):
    """A request a live session will not honour: a bad URL, an empty message, a session that is not running."""


def _now() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds")


def read_transcript(out_dir: Path) -> list[dict[str, Any]]:
    path = out_dir / TRANSCRIPT_FILE
    if not path.is_file():
        return []
    out = []
    for line in path.read_text(encoding="utf-8").splitlines():
        try:
            entry = json.loads(line)
        except ValueError:
            continue
        if isinstance(entry, dict):
            out.append(entry)
    return out


def _activity(call: dict[str, Any]) -> str:
    """One tool call the orchestrator or a minion started, in words: "http_request: GET /api/orders/2"."""
    name = str(call.get("name") or "")
    args = call.get("input") if isinstance(call.get("input"), dict) else {}
    assert isinstance(args, dict)
    if name in ("Task", "Agent"):
        text = f"Delegating to {args.get('subagent_type') or 'a minion'}: {args.get('description') or ''}"
    else:
        tool = name.removeprefix(f"mcp__{SERVER}__")
        what = args.get("summary") or " ".join(str(args.get(k) or "") for k in ("method", "url", "command", "selector", "category", "scope", "focus")).strip()
        text = f"{tool}: {what}" if what else tool
    return text[:ACTIVITY_CAP]


def kill_tree(proc: subprocess.Popen[str]) -> None:
    """End the orchestrator and everything it started (its attack server, its subagents, a browser). Killing only the
    process we launched left those running after "Stop now", still spending the person's plan."""
    if proc.poll() is not None:
        return
    try:
        if sys.platform == "win32":
            subprocess.run(["taskkill", "/PID", str(proc.pid), "/T", "/F"], capture_output=True, timeout=15, check=False)
        else:
            os.killpg(os.getpgid(proc.pid), signal.SIGKILL)  # the session was started in its own process group
    except (OSError, subprocess.SubprocessError):
        pass
    if proc.poll() is None:
        proc.kill()


class LiveSession:
    """One open orchestrator. Thread-safe: the app's request threads send and read while a reader thread consumes output."""

    def __init__(self, out_dir: Path, proc: subprocess.Popen[str]) -> None:
        self.out_dir = out_dir
        self.proc = proc
        self.lock = threading.Lock()
        self.partial = ""  # the orchestrator's reply as it streams in
        self.busy = False  # a turn is in progress
        self.stopped = False  # ended by the operator (or the app closing), not by finishing
        self.cost_usd = 0.0
        self.timer = threading.Timer(ATTACK_TIMEOUT, self.stop)  # a time limit only ends a session that hangs
        self.timer.daemon = True
        self.reader = threading.Thread(target=self._read, daemon=True)

    def running(self) -> bool:
        return self.proc.poll() is None

    def _append(self, role: str, text: str) -> None:
        with self.lock, (self.out_dir / TRANSCRIPT_FILE).open("a", encoding="utf-8") as f:
            f.write(json.dumps({"role": role, "text": text, "at": _now()}, ensure_ascii=False) + "\n")

    def _write(self, text: str) -> None:
        assert self.proc.stdin is not None
        self.proc.stdin.write(json.dumps({"type": "user", "message": {"role": "user", "content": text}}) + "\n")
        self.proc.stdin.flush()

    def send(self, text: object, *, first_prompt: str | None = None) -> None:
        """One operator message. The first one goes in wrapped in the fixed prompt; the transcript shows only what they typed."""
        if not isinstance(text, str) or not text.strip():
            raise LiveError("the message is empty")
        if len(text) > MAX_MESSAGE:
            raise LiveError(f"the message is longer than {MAX_MESSAGE} characters")
        if not self.running():
            raise LiveError("this red team session has ended")
        try:
            self._write(first_prompt if first_prompt is not None else text.strip())
        except (OSError, ValueError) as exc:
            raise LiveError("this red team session has ended") from exc
        self._append("operator", text.strip())
        with self.lock:
            self.busy = True

    def state(self) -> dict[str, Any]:
        with self.lock:
            partial, busy, cost = self.partial, self.busy, self.cost_usd
        return {"running": self.running(), "busy": busy and self.running(), "partial": partial, "cost_usd": round(cost, 4), "transcript": read_transcript(self.out_dir)}

    def finish(self) -> None:
        """End the session cleanly: close its input, so the orchestrator exits once it has stopped."""
        try:
            if self.proc.stdin is not None:
                self.proc.stdin.close()
        except OSError:
            pass

    def stop(self) -> None:
        """End it now (the operator's Stop, the app closing, or the time limit). The run is marked stopped."""
        with self.lock:
            self.stopped = True
        kill_tree(self.proc)

    def _read(self) -> None:
        cc = ClaudeCode()
        assert self.proc.stdout is not None
        for line in self.proc.stdout:
            try:
                e = json.loads(line)
            except ValueError:
                continue
            if not isinstance(e, dict):
                continue
            kind = e.get("type")
            if kind == "stream_event" and not e.get("parent_tool_use_id"):  # the orchestrator's own words, not a minion's
                ev = cc.parse(line)
                if ev and "delta" in ev:
                    with self.lock:
                        self.partial += str(ev["delta"])
            elif kind == "assistant":
                message = e.get("message") if isinstance(e.get("message"), dict) else {}
                assert isinstance(message, dict)
                for c in message.get("content") or []:
                    if isinstance(c, dict) and c.get("type") == "tool_use":
                        self._append("activity", _activity(c))
            elif kind == "result":
                ev = cc.parse(line) or {}
                with self.lock:
                    text, self.partial, self.busy = (str(ev.get("final") or "") or self.partial), "", False
                    self.cost_usd += float(e.get("total_cost_usd") or 0)
                if "error" in ev:
                    self._append("activity", f"error: {ev['error']}")
                elif text.strip():
                    self._append("agent", text.strip())
        self.proc.wait()
        self.timer.cancel()
        self._ended()

    def _ended(self) -> None:
        with self.lock:
            self.busy = False
            leftover, self.partial = self.partial, ""
        if leftover.strip():
            self._append("agent", leftover.strip())
        ledger = Ledger.load(self.out_dir)
        ledger.set_status("stopped" if self.stopped or self.proc.returncode else "done")
        self._append("activity", "Session stopped." if ledger.run.status == "stopped" else "Session ended.")
        try:
            from vibesecure.attack.graph import ATTACK_HTML_FILE, write_attack_graph

            write_attack_graph(self.out_dir / ATTACK_HTML_FILE, ledger.run)
        except OSError:
            pass


class Sessions:
    """The app's open sessions, by run id. One runs at a time: they would share the target, its ports and the browser."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._by_id: dict[str, LiveSession] = {}

    def get(self, rid: str) -> LiveSession | None:
        with self._lock:
            return self._by_id.get(rid)

    def start(
        self, cache_dir: Path | None, *, target_url: object, mode: object, request: object, workdir: Path, map_dir: Path | None,
        exe: str | None = None, args: list[str] | None = None, scan_dir: Path | None = None, routes_kw: dict[str, Any] | None = None,
    ) -> LiveSession:
        """Create the run and open its orchestrator with the operator's first message. `exe` and `args` are for tests."""
        if not isinstance(target_url, str) or not URL_RE.match(target_url.strip()):
            raise LiveError("the target must be an http(s) URL of the app you are running")
        if mode not in ("manual", "auto"):
            raise LiveError("mode must be manual or auto")
        if not isinstance(request, str) or not request.strip():
            raise LiveError("say what the red team should test")
        with self._lock:
            if any(s.running() for s in self._by_id.values()):
                raise LiveError("a red team session is already running; stop it first")
        url = target_url.strip()
        path = exe or shutil.which(ClaudeCode.binary)
        if path is None:
            raise LiveError("no_agent")
        host = re.sub(r"[^A-Za-z0-9._-]+", "_", url.split("://", 1)[1]) or "target"
        out_dir = (attacks_dir(cache_dir) / f"{host}-{datetime.now():%Y%m%d-%H%M%S-%f}").resolve()
        ledger = Ledger.create(out_dir, target_url=url, scope=AttackScope.REPO, mode=AttackMode(mode))
        # what code this run tests; hashed beside the session so a large repo never delays its start
        threading.Thread(target=snapshot.record, args=(out_dir, workdir.resolve()), daemon=True).start()
        from vibesecure.attack import routes

        # the scan's AI-route classification, run the first time a red team needs it and reused while the code is unchanged
        from vibesecure.attack import recheck

        from vibesecure.attack import models as attack_models

        chosen = attack_models.load(cache_dir)  # the person's model for each role, the defaults where they chose none
        ai_routes = routes.for_attack(scan_dir or map_dir, out_dir, **{"model": chosen["routes"], **(routes_kw or {})})
        to_recheck = recheck.for_attack(scan_dir or map_dir, out_dir)  # findings whose file changed since the scan
        from vibesecure.attack import stages

        stages.record(out_dir, scan_dir or map_dir, map_dir, ai_routes,
                      routes.why_none(scan_dir or map_dir) if ai_routes is None else None, to_recheck)
        mcp_path, agents_path = write_launch_files(out_dir, _serve_command(out_dir, workdir.resolve(), map_dir), chosen)
        env = {k: v for k, v in os.environ.items() if k not in SCRUBBED_ENV}
        proc = subprocess.Popen(
            [path, *(args if args is not None else orchestrator_args(mcp_path, agents_path, model=chosen["orchestrator"], live=True))],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, cwd=out_dir, env=env, encoding="utf-8", errors="replace",
            start_new_session=sys.platform != "win32",  # its own process group, so Stop can end everything it started
        )
        session = LiveSession(out_dir, proc)
        session.reader.start()
        session.timer.start()
        session.send(request, first_prompt=live_prompt(ledger.run, map_dir is not None, request, ai_routes, to_recheck))
        with self._lock:
            self._by_id[ledger.run.id] = session
        return session

    def stop_all(self) -> None:
        with self._lock:
            sessions = list(self._by_id.values())
        for s in sessions:
            s.stop()
        for s in sessions:  # let each record that it stopped before the app exits
            if s.reader.is_alive():
                s.reader.join(timeout=10)
