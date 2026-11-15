"""The app's red team endpoints: list runs, a run's detail with pending actions, the attack-path page, and approve/reject."""

from __future__ import annotations

import json
import threading
import urllib.error
import urllib.request
from collections.abc import Iterator
from pathlib import Path

import pytest

from vibesecure.attack.approve import read_decision
from vibesecure.attack.graph import PAGE_MARK
from vibesecure.attack.ledger import Ledger
from vibesecure.cli.app_server import COOKIE, AppServer
from vibesecure.schema.attack import ActionKind, Approval, AttackMode, AttackScope

TOKEN = "secret-token"


@pytest.fixture
def server(tmp_path: Path) -> Iterator[tuple[AppServer, str, Path]]:
    cache = tmp_path / "cache"
    d = cache / "attacks" / "run1"
    led = Ledger.create(d, target_url="http://127.0.0.1:3000", scope=AttackScope.REPO, mode=AttackMode.MANUAL)
    led.add(ActionKind.SCRIPT, "start the app", "uvicorn app:app", approval=Approval.PENDING)
    srv = AppServer(0, TOKEN, cache)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield srv, led.run.id, d
    srv.shutdown()
    srv.server_close()


def _req(srv: AppServer, path: str, method: str = "GET", body: object = None, headers: dict[str, str] | None = None) -> tuple[int, bytes, dict[str, str]]:
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(f"http://127.0.0.1:{srv.server_address[1]}{path}", data=data, method=method, headers=headers or {})
    try:
        with urllib.request.urlopen(req) as resp:
            return resp.status, resp.read(), dict(resp.headers)
    except urllib.error.HTTPError as err:
        return err.code, err.read(), dict(err.headers)


def _cookie() -> dict[str, str]:
    return {"Cookie": f"{COOKIE}={TOKEN}"}


def test_list_shows_the_run(server: tuple[AppServer, str, Path]) -> None:
    srv, rid, _ = server
    status, body, _ = _req(srv, "/api/attacks?t=" + TOKEN)
    assert status == 200
    rows = json.loads(body)
    assert rows and rows[0]["id"] == rid
    assert rows[0]["target"] == "http://127.0.0.1:3000"
    assert "counts" in rows[0]


def test_detail_includes_pending_actions(server: tuple[AppServer, str, Path]) -> None:
    srv, rid, _ = server
    status, body, _ = _req(srv, f"/api/attacks/{rid}", headers=_cookie())
    assert status == 200
    detail = json.loads(body)
    assert detail["mode"] == "manual"
    assert len(detail["pending"]) == 1
    assert detail["pending"][0]["summary"] == "start the app"
    assert len(detail["coverage"]) == 30  # the whole OWASP frame


def test_graph_page_is_served(server: tuple[AppServer, str, Path]) -> None:
    srv, rid, _ = server
    status, body, headers = _req(srv, f"/api/attacks/{rid}/graph", headers=_cookie())
    assert status == 200
    assert headers["Content-Type"].startswith("text/html")
    assert f'content="{PAGE_MARK}"' in body.decode("utf-8")


def test_approve_writes_the_decision(server: tuple[AppServer, str, Path]) -> None:
    srv, rid, d = server
    step_id = json.loads(_req(srv, f"/api/attacks/{rid}", headers=_cookie())[1])["pending"][0]["id"]
    status, _, _ = _req(srv, f"/api/attacks/{rid}/approve", "POST", {"step_id": step_id}, {"Content-Type": "application/json", **_cookie()})
    assert status == 200
    assert read_decision(d, step_id) is True


def test_reject_writes_the_decision(server: tuple[AppServer, str, Path]) -> None:
    srv, rid, d = server
    step_id = json.loads(_req(srv, f"/api/attacks/{rid}", headers=_cookie())[1])["pending"][0]["id"]
    status, _, _ = _req(srv, f"/api/attacks/{rid}/reject", "POST", {"step_id": step_id}, {"Content-Type": "application/json", **_cookie()})
    assert status == 200
    assert read_decision(d, step_id) is False


def test_unknown_run_is_404(server: tuple[AppServer, str, Path]) -> None:
    srv, _, _ = server
    assert _req(srv, "/api/attacks/nope", headers=_cookie())[0] == 404
    assert _req(srv, "/api/attacks/nope/graph", headers=_cookie())[0] == 404


def test_approve_needs_the_cookie(server: tuple[AppServer, str, Path]) -> None:
    srv, rid, _ = server
    assert _req(srv, f"/api/attacks/{rid}/approve", "POST", {"step_id": "x"}, {"Content-Type": "application/json"})[0] == 401
