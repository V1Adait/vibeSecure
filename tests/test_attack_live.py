from __future__ import annotations

import functools
import json
import sys
import threading
import time
import urllib.error
import urllib.request
from collections.abc import Callable, Iterator
from pathlib import Path

import pytest

from vibesecure.attack import live
from vibesecure.attack.launch import orchestrator_args
from vibesecure.attack.ledger import Ledger
from vibesecure.attack.minions import MCP_TOOLS, ORCHESTRATOR_TOOLS, minions
from vibesecure.attack.prompts import RULES, live_prompt
from vibesecure.cli.app_server import COOKIE, AppServer
from vibesecure.schema.attack import AttackMode, AttackRun, AttackScope

FAKE = r'''
import json, sys
turn = 0
for line in sys.stdin:
    msg = json.loads(line)["message"]["content"]
    turn += 1
    first = "rules of engagement" in msg.lower() and "The operator's request:" in msg
    out = [
        {"type": "stream_event", "event": {"delta": {"type": "text_delta", "text": "Plan "}}},
        {"type": "stream_event", "parent_tool_use_id": "t1", "event": {"delta": {"type": "text_delta", "text": "MINION"}}},
        {"type": "assistant", "message": {"content": [{"type": "tool_use", "name": "mcp__vibesecure-attack__http_request",
            "input": {"method": "GET", "url": "http://127.0.0.1:3000/api/orders/2", "summary": "read another user's order"}}]}},
        {"type": "result", "result": ("FIRST " if first else "NEXT ") + str(turn), "total_cost_usd": 0.01},
    ]
    for e in out:
        print(json.dumps(e), flush=True)
'''


def _wait(cond: Callable[[], bool], seconds: float = 15) -> None:
    deadline = time.monotonic() + seconds
    while not cond():
        if time.monotonic() > deadline:
            raise AssertionError("timed out")
        time.sleep(0.05)


@pytest.fixture
def fake(tmp_path: Path) -> list[str]:
    script = tmp_path / "fake_claude.py"
    script.write_text(FAKE, encoding="utf-8")
    return [str(script)]


def _start(sessions: live.Sessions, cache: Path, fake: list[str], **kw: object) -> live.LiveSession:
    args = {"target_url": "http://127.0.0.1:3000", "mode": "manual", "request": "checkout and the orders API", "workdir": cache, "map_dir": None}
    args.update(kw)
    return sessions.start(cache, exe=sys.executable, args=fake, **args)  # type: ignore[arg-type]


def _agent_lines(s: live.LiveSession) -> list[str]:
    return [m["text"] for m in live.read_transcript(s.out_dir) if m["role"] == "agent"]


def test_a_session_opens_with_the_operators_request_and_answers_each_message(tmp_path: Path, fake: list[str]) -> None:
    sessions = live.Sessions()
    s = _start(sessions, tmp_path, fake)
    _wait(lambda: _agent_lines(s) == ["FIRST 1"])  # the first message went in wrapped in the fixed prompt
    lines = live.read_transcript(s.out_dir)
    assert lines[0] == {"role": "operator", "text": "checkout and the orders API", "at": lines[0]["at"]}  # only what they typed is shown
    assert any(m["role"] == "activity" and m["text"] == "http_request: read another user's order" for m in lines)
    s.send("go deeper on /api/orders")
    _wait(lambda: _agent_lines(s) == ["FIRST 1", "NEXT 2"])
    state = s.state()
    assert state["running"] and not state["busy"] and state["partial"] == "" and state["cost_usd"] == 0.02
    assert "MINION" not in json.dumps(state)  # a minion's words are not streamed as the orchestrator's
    s.finish()
    _wait(lambda: not s.reader.is_alive())
    assert Ledger.load(s.out_dir).run.status == "done"
    with pytest.raises(live.LiveError):
        s.send("anything")


def test_stop_ends_the_session_at_once_and_marks_the_run_stopped(tmp_path: Path, fake: list[str]) -> None:
    sessions = live.Sessions()
    s = _start(sessions, tmp_path, fake)
    _wait(lambda: bool(_agent_lines(s)))
    sessions.stop_all()  # what the app does when it closes
    assert not s.running()
    assert Ledger.load(s.out_dir).run.status == "stopped"
    assert live.read_transcript(s.out_dir)[-1]["text"] == "Session stopped."


def test_one_session_at_a_time_and_bad_input_is_refused(tmp_path: Path, fake: list[str]) -> None:
    sessions = live.Sessions()
    for bad in ({"target_url": "file:///etc/passwd"}, {"target_url": "localhost:3000"}, {"mode": "yolo"}, {"request": "  "}):
        with pytest.raises(live.LiveError):
            _start(sessions, tmp_path, fake, **bad)
    s = _start(sessions, tmp_path, fake)
    with pytest.raises(live.LiveError, match="already running"):
        _start(sessions, tmp_path, fake)
    with pytest.raises(live.LiveError):
        s.send("x" * (live.MAX_MESSAGE + 1))
    sessions.stop_all()


def test_the_live_prompt_keeps_the_fixed_prefix_and_ends_with_the_request() -> None:
    run = AttackRun(id="r", target_url="http://127.0.0.1:3000", scope=AttackScope.REPO, mode=AttackMode.MANUAL)
    p = live_prompt(run, map_available=True, request="login and the admin API")
    assert p.startswith(RULES) and p.endswith("The operator's request:\nlogin and the admin API")
    assert "set_scope" in p and "wait for the operator" in p


def test_only_the_orchestrator_may_record_the_scope(tmp_path: Path) -> None:
    args = orchestrator_args(tmp_path / "mcp.json", tmp_path / "agents.json", live=True)
    assert args[:3] == ["-p", "--input-format", "stream-json"]
    assert "mcp__vibesecure-attack__set_scope" in args
    assert set(ORCHESTRATOR_TOOLS) - set(MCP_TOOLS) == {"mcp__vibesecure-attack__get_coverage", "mcp__vibesecure-attack__set_scope"}
    assert all("mcp__vibesecure-attack__set_scope" not in m["tools"] for m in minions().values())  # type: ignore[operator]
    assert "--input-format" not in orchestrator_args(tmp_path / "m", tmp_path / "a")  # `attack run` is unchanged
    led = Ledger.create(tmp_path / "run", target_url="http://x", scope=AttackScope.REPO, mode=AttackMode.AUTO)
    led.set_scope(AttackScope.FEATURE, "checkout, orders")
    assert (Ledger.load(tmp_path / "run").run.scope, Ledger.load(tmp_path / "run").run.focus) == (AttackScope.FEATURE, "checkout, orders")
    led.set_scope(AttackScope.REPO, "ignored")
    assert Ledger.load(tmp_path / "run").run.focus is None


# ---- the app's endpoints ----

TOKEN = "secret-token"


@pytest.fixture
def server(tmp_path: Path, fake: list[str], monkeypatch: pytest.MonkeyPatch) -> Iterator[AppServer]:
    from vibesecure.cli import agent_runner

    monkeypatch.setattr(agent_runner, "available", lambda _n: True)
    srv = AppServer(0, TOKEN, tmp_path / "cache")
    srv.live.start = functools.partial(srv.live.start, exe=sys.executable, args=fake)  # type: ignore[method-assign]
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield srv
    srv.live.stop_all()
    srv.shutdown()
    srv.server_close()


def _call(srv: AppServer, path: str, body: object = None) -> tuple[int, dict[str, object]]:
    headers = {"Cookie": f"{COOKIE}={TOKEN}"}
    data = None
    if body is not None:
        data, headers["Content-Type"] = json.dumps(body).encode(), "application/json"
    req = urllib.request.Request(f"http://127.0.0.1:{srv.server_address[1]}{path}", data=data, method="POST" if body is not None else "GET", headers=headers)
    try:
        with urllib.request.urlopen(req) as resp:
            return resp.status, json.loads(resp.read())
    except urllib.error.HTTPError as err:
        return err.code, json.loads(err.read())


def test_the_window_starts_steers_and_stops_a_session(server: AppServer) -> None:
    status, started = _call(server, "/api/attacks/live", {"url": "http://127.0.0.1:3000", "mode": "manual", "text": "the whole app"})
    assert status == 200
    rid = str(started["id"])
    _wait(lambda: "FIRST 1" in json.dumps(_call(server, f"/api/attacks/{rid}/live")[1]))
    assert _call(server, f"/api/attacks/{rid}/live/send", {"text": "skip the login"})[0] == 200
    _wait(lambda: "NEXT 2" in json.dumps(_call(server, f"/api/attacks/{rid}/live")[1]))
    assert _call(server, f"/api/attacks/{rid}/live/stop", {})[0] == 200
    _wait(lambda: _call(server, f"/api/attacks/{rid}")[1]["status"] == "stopped")
    state = _call(server, f"/api/attacks/{rid}/live")[1]
    assert state["running"] is False
    assert _call(server, f"/api/attacks/{rid}/live/send", {"text": "more"})[0] == 400


def test_the_window_refuses_a_bad_start_and_an_unknown_session(server: AppServer) -> None:
    assert _call(server, "/api/attacks/live", {"url": "ftp://x", "text": "go"})[0] == 400
    assert _call(server, "/api/attacks/live", {"url": "http://x", "text": "go", "project": "nope"})[0] == 400
    assert _call(server, "/api/attacks/nope/live")[0] == 404
    assert _call(server, "/api/attacks/nope/live/send", {"text": "hi"})[0] == 400


def test_stop_ends_the_whole_tree_the_orchestrator_started(tmp_path: Path) -> None:
    """Killing only the process we launched left its attack server and subagents running after "Stop now"."""
    import os
    import subprocess
    import sys
    import time

    from vibesecure.attack.live import kill_tree

    child = "import time; time.sleep(60)"
    parent = f"import subprocess, sys, time; c = subprocess.Popen([sys.executable, '-c', {child!r}]); print(c.pid, flush=True); time.sleep(60)"
    proc = subprocess.Popen([sys.executable, "-c", parent], stdout=subprocess.PIPE, text=True, start_new_session=sys.platform != "win32")
    assert proc.stdout is not None
    child_pid = int(proc.stdout.readline())

    def alive(pid: int) -> bool:
        if sys.platform == "win32":
            out = subprocess.run(["tasklist", "/FI", f"PID eq {pid}", "/NH"], capture_output=True, text=True).stdout
            return str(pid) in out
        try:
            os.kill(pid, 0)
        except OSError:
            return False
        return True

    assert alive(child_pid)
    kill_tree(proc)
    proc.wait(timeout=10)
    deadline = time.time() + 10
    while alive(child_pid) and time.time() < deadline:
        time.sleep(0.2)
    assert not alive(child_pid)
