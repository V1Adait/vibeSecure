"""Starting work from the app: a scan and Evaluate's jobs run our own CLI as a child process, with arguments built by the
server from checked values (a folder that exists, a scan from the list, an http URL). Starting one is a strict write.
A stand-in replaces the CLI here, so no scan or agent really runs."""

from __future__ import annotations

import json
import sys
import threading
import time
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from tests.test_attack_app import TOKEN, _cookie, _req
from vibesecure.cli import agent_runner, jobs, main, runs
from vibesecure.cli.app_server import AppServer
from vibesecure.report.json_report import REPORT_FILE

# prints the arguments it was given, and waits a while when one of them names a "slow" folder
STAND_IN = [sys.executable, "-c", "import sys, time; print('ran', *sys.argv[1:], flush=True); time.sleep(30 if any('slow' in a for a in sys.argv) else 0)"]
JSON = {"Content-Type": "application/json"}


def _wait(srv: AppServer, jid: str, status: str = "running") -> dict[str, Any]:
    for _ in range(200):
        state = json.loads(_req(srv, f"/api/jobs/{jid}", headers=_cookie())[1])
        if state["status"] != status:
            return dict(state)
        time.sleep(0.05)
    raise AssertionError("the job did not change")


@pytest.fixture
def server(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[tuple[AppServer, Path]]:
    cache = tmp_path / "cache"
    out = tmp_path / "scan"
    (out / ".cache").mkdir(parents=True)
    (out / ".cache" / "scan.json").write_text("{}", encoding="utf-8")
    (out / REPORT_FILE).write_text("{}", encoding="utf-8")
    runs.record_run(out, tmp_path / "shop", "no_issues_found", "ok", {}, cache_dir=cache)
    monkeypatch.setattr(agent_runner, "available", lambda name: True)
    srv = AppServer(0, TOKEN, cache)
    srv.jobs = jobs.Jobs(cmd=STAND_IN)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield srv, tmp_path
    srv.jobs.stop_all()
    srv.shutdown()
    srv.server_close()


def test_a_scan_runs_our_cli_on_the_folder_and_writes_under_the_cache(server: tuple[AppServer, Path]) -> None:
    srv, tmp = server
    project = tmp / "shop"
    project.mkdir()
    status, body, _ = _req(srv, "/api/jobs", "POST", {"kind": "scan", "path": str(project)}, {**JSON, **_cookie()})
    started = json.loads(body)
    assert status == 200 and started["kind"] == "scan" and started["label"] == "shop"
    done = _wait(srv, started["id"])
    assert done["status"] == "done" and done["code"] == 0
    line = done["lines"][0]
    out = jobs.scan_folder(tmp / "cache", project.resolve())
    assert line == f"ran scan {project.resolve()} --out {out}"
    assert started["scan"] == runs.run_id(out)  # the app opens this scan's report when it finishes
    assert json.loads(_req(srv, "/api/jobs", headers=_cookie())[1])[0]["id"] == started["id"]


def test_starting_a_job_is_a_strict_write(server: tuple[AppServer, Path]) -> None:
    srv, tmp = server
    body = {"kind": "scan", "path": str(tmp)}
    assert _req(srv, "/api/jobs", "POST", body, JSON)[0] == 401  # no cookie
    assert _req(srv, "/api/jobs", "POST", body, {**JSON, "Origin": "http://evil.example", **_cookie()})[0] == 403
    assert _req(srv, "/api/jobs", "GET")[0] == 401
    for bad in ({"kind": "scan", "path": "relative/folder"}, {"kind": "scan", "path": str(tmp / "missing")}, {"kind": "scan", "path": str(tmp / "cache")},
                {"kind": "scan"}, {"kind": "rm -rf"}):  # fmt: skip
        assert _req(srv, "/api/jobs", "POST", bad, {**JSON, **_cookie()})[0] == 400, bad
    assert srv.jobs.listing() == []


def test_only_one_scan_at_a_time_and_it_can_be_stopped(server: tuple[AppServer, Path]) -> None:
    srv, tmp = server
    slow = tmp / "slow"
    slow.mkdir()
    first = json.loads(_req(srv, "/api/jobs", "POST", {"kind": "scan", "path": str(slow)}, {**JSON, **_cookie()})[1])
    status, body, _ = _req(srv, "/api/jobs", "POST", {"kind": "scan", "path": str(slow)}, {**JSON, **_cookie()})
    assert status == 400 and "already running" in json.loads(body)["error"]
    assert _req(srv, f"/api/jobs/{first['id']}/stop", "POST", {}, {**JSON, **_cookie()})[0] == 200
    assert _wait(srv, first["id"])["status"] == "stopped"
    assert _req(srv, "/api/jobs/nope/stop", "POST", {}, {**JSON, **_cookie()})[0] == 404


def test_evaluate_jobs_name_a_listed_scan_and_a_checked_url(server: tuple[AppServer, Path]) -> None:
    srv, tmp = server
    scan = runs.list_runs(tmp / "cache")[0]["id"]
    out = str((tmp / "scan").resolve())
    auth = {**JSON, **_cookie()}
    assert _req(srv, "/api/jobs", "POST", {"kind": "evaluate-generate", "scan": "nope"}, auth)[0] == 400
    assert b"write the test cases first" in _req(srv, "/api/jobs", "POST", {"kind": "evaluate-run", "scan": scan, "target": "http://localhost:3000"}, auth)[1]
    gen = json.loads(_req(srv, "/api/jobs", "POST", {"kind": "evaluate-generate", "scan": scan}, auth)[1])
    assert _wait(srv, gen["id"])["lines"] == [f"ran evaluate generate {out}"]
    (tmp / "scan" / "evaluate").mkdir()
    (tmp / "scan" / "evaluate" / "cases.json").write_text("{}", encoding="utf-8")
    assert _req(srv, "/api/jobs", "POST", {"kind": "evaluate-run", "scan": scan, "target": "file:///etc/passwd"}, auth)[0] == 400
    run = json.loads(_req(srv, "/api/jobs", "POST", {"kind": "evaluate-run", "scan": scan, "target": "http://localhost:3000"}, auth)[1])
    assert _wait(srv, run["id"])["lines"] == [f"ran evaluate run {out} --target http://localhost:3000"]


def test_evaluate_needs_claude_code(server: tuple[AppServer, Path], monkeypatch: pytest.MonkeyPatch) -> None:
    srv, tmp = server
    monkeypatch.setattr(agent_runner, "available", lambda name: False)
    scan = runs.list_runs(tmp / "cache")[0]["id"]
    status, body, _ = _req(srv, "/api/jobs", "POST", {"kind": "evaluate-generate", "scan": scan}, {**JSON, **_cookie()})
    assert status == 409 and json.loads(body)["error"] == "no_agent"


def test_vibesecure_with_no_command_opens_the_app(monkeypatch: pytest.MonkeyPatch) -> None:
    from vibesecure.cli import app_server

    called: dict[str, Any] = {}
    monkeypatch.setattr(app_server, "serve", lambda port, open_browser: called.update(port=port, open_browser=open_browser) or 0)
    assert main.main([]) == 0 and called == {"port": 0, "open_browser": True}
