"""The gated actions run a script or send a request only after approval, and trim what they return."""

from __future__ import annotations

import sys
import threading
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest

from vibesecure.attack.actions import MAX_OUTPUT, Actions
from vibesecure.attack.gate import Gate
from vibesecure.attack.ledger import Ledger
from vibesecure.schema.attack import Approval, AttackMode, AttackScope, Outcome

PY = sys.executable


class _Handler(BaseHTTPRequestHandler):
    hits = 0
    body = b"ok"

    def do_GET(self) -> None:  # noqa: N802
        type(self).hits += 1
        self.send_response(200)
        self.end_headers()
        self.wfile.write(type(self).body)

    def log_message(self, *a: object) -> None:
        pass


@pytest.fixture
def server() -> Iterator[str]:
    _Handler.hits = 0
    _Handler.body = b"ok"
    httpd = HTTPServer(("127.0.0.1", 0), _Handler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    try:
        yield f"http://127.0.0.1:{httpd.server_address[1]}/"
    finally:
        httpd.shutdown()


def _actions(tmp_path: Path, mode: AttackMode, approver=None) -> Actions:  # type: ignore[no-untyped-def]
    led = Ledger.create(tmp_path, target_url="http://127.0.0.1", scope=AttackScope.REPO, mode=mode)
    return Actions(Gate(led, mode, approver=approver), tmp_path)


def test_http_request_auto_sends_and_returns_a_trimmed_response(tmp_path: Path, server: str) -> None:
    act = _actions(tmp_path, AttackMode.AUTO)
    result = act.http_request("GET", server, summary="probe root")
    assert result["status"] == 200
    assert result["body"] == "ok"
    assert _Handler.hits == 1
    step = act.gate.ledger.run.steps[0]
    assert step.approval is Approval.AUTO
    assert step.outcome is Outcome.FAILED  # it ran; no vulnerability claimed yet


def test_http_request_rejected_in_manual_mode_is_never_sent(tmp_path: Path, server: str) -> None:
    act = _actions(tmp_path, AttackMode.MANUAL, approver=lambda s: False)
    result = act.http_request("GET", server)
    assert result["blocked"] is True
    assert _Handler.hits == 0  # the gate stopped it before the socket was touched
    assert act.gate.ledger.run.steps[0].outcome is Outcome.BLOCKED


def test_http_request_trims_a_large_body(tmp_path: Path, server: str) -> None:
    _Handler.body = b"a" * (MAX_OUTPUT + 5000)
    act = _actions(tmp_path, AttackMode.AUTO)
    body = act.http_request("GET", server)["body"]
    assert isinstance(body, str)
    assert "trimmed" in body
    assert len(body) < MAX_OUTPUT + 200


def test_http_request_transport_error_is_reported_not_raised(tmp_path: Path) -> None:
    act = _actions(tmp_path, AttackMode.AUTO)
    result = act.http_request("GET", "http://127.0.0.1:9/")  # nothing listens on port 9
    assert "error" in result
    assert act.gate.ledger.run.steps[0].outcome is Outcome.ERROR


def test_run_script_auto_runs_and_captures_output(tmp_path: Path) -> None:
    act = _actions(tmp_path, AttackMode.AUTO)
    result = act.run_script(f'"{PY}" -c "print(\'hello world\')"')
    assert result["exit_code"] == 0
    assert "hello world" in str(result["output"])


def test_run_script_rejected_in_manual_mode_does_not_run(tmp_path: Path) -> None:
    marker = tmp_path / "ran.txt"
    act = _actions(tmp_path, AttackMode.MANUAL, approver=lambda s: False)
    cmd = f'"{PY}" -c "open(r\'{marker}\', \'w\').close()"'
    result = act.run_script(cmd, summary="write a file")
    assert result["blocked"] is True
    assert not marker.exists()  # the command never ran


def test_run_script_background_starts_and_close_stops_it(tmp_path: Path) -> None:
    act = _actions(tmp_path, AttackMode.AUTO)
    result = act.run_script(f'"{PY}" -c "import time; time.sleep(30)"', summary="start the app", background=True)
    assert result.get("background") is True
    assert isinstance(result.get("pid"), int)
    act.close()  # must not hang; kills the sleeper


def test_record_outcome_without_evidence_and_control_is_unconfirmed(tmp_path: Path, server: str) -> None:
    # 2026-11-25: a claimed success counts only once code confirms it against a control (tests/test_attack_proof.py)
    act = _actions(tmp_path, AttackMode.AUTO)
    sid = str(act.http_request("GET", server)["id"])
    act.record_outcome(sid, True, "reflected <script> ran in the page")
    step = act.gate.ledger.run.steps[0]
    assert step.outcome is Outcome.UNCONFIRMED
    assert "reflected" in step.detail and step.proof is not None and not step.proof.confirmed
