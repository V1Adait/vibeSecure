"""The app's Evaluate routes: the overview of every scan's cases and runs, one scan's cases, one run's result, and the
person confirming an endpoint (a strict write). A run id is only ever a timestamp, so no other path is read."""

from __future__ import annotations

import json
import threading
from collections.abc import Iterator
from pathlib import Path

import pytest

from tests.test_attack_app import TOKEN, _cookie, _req
from vibesecure.cli import runs
from vibesecure.cli.app_server import AppServer
from vibesecure.evaluate.generate import CASES, DROPPED, FOLDER
from vibesecure.evaluate.run import RESULT, RUNS
from vibesecure.report.json_report import REPORT_FILE
from vibesecure.schema.evaluate import EvalCase, EvalCaseSet, FeatureEndpoint, Origin


@pytest.fixture
def server(tmp_path: Path) -> Iterator[tuple[AppServer, str, Path]]:
    cache = tmp_path / "cache"
    out = tmp_path / "scan"
    (out / FOLDER / RUNS / "20261117-101500").mkdir(parents=True)
    (out / REPORT_FILE).write_text("{}", encoding="utf-8")
    runs.record_run(out, tmp_path / "shop", "no_issues_found", "ok", {}, cache_dir=cache)
    ep = FeatureEndpoint(feature="Refund agent", path="/chat", body={"q": "{{message}}"}, answer_path="reply")
    case = EvalCase(id="refund-1", feature="Refund agent", turns=["Refund order 1150"], expected="refunds it",
                    checks=[{"check": "task_completed"}], origin=Origin.GENERATED)  # type: ignore[list-item]
    (out / FOLDER / CASES).write_text(EvalCaseSet(project="shop", endpoints=[ep], cases=[case]).model_dump_json(), encoding="utf-8")
    (out / FOLDER / DROPPED).write_text(json.dumps([{"kind": "case", "what": "refund-2", "reason": "tool 'cancel_refund' is not in the repository's source"}]), encoding="utf-8")
    (out / FOLDER / RUNS / "20261117-101500" / RESULT).write_text(json.dumps({"id": "20261117-101500", "target": "http://localhost:3000", "pass_rate": 100.0,
                                                                              "totals": {"cases": 1, "pass": 1, "fail": 0, "error": 0, "unsure": 0}}), encoding="utf-8")
    srv = AppServer(0, TOKEN, cache)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield srv, runs.list_runs(cache)[0]["id"], out
    srv.shutdown()
    srv.server_close()


def test_the_overview_lists_cases_endpoints_and_runs(server: tuple[AppServer, str, Path]) -> None:
    srv, scan, _ = server
    status, body, _ = _req(srv, "/api/evaluate", headers=_cookie())
    rows = json.loads(body)
    assert status == 200 and rows[0]["scan"] == scan and rows[0]["project"] == "shop" and rows[0]["cases"] == 1
    assert rows[0]["endpoints"][0]["confirmed"] is False
    assert rows[0]["runs"][0]["pass_rate"] == 100.0
    assert _req(srv, "/api/evaluate")[0] == 401  # the token is needed


def test_cases_and_a_run_are_served_and_nothing_else_is_read(server: tuple[AppServer, str, Path]) -> None:
    srv, scan, _ = server
    d = json.loads(_req(srv, f"/api/evaluate/{scan}/cases", headers=_cookie())[1])
    assert d["set"]["cases"][0]["id"] == "refund-1" and "cancel_refund" in d["dropped"][0]["reason"]
    assert json.loads(_req(srv, f"/api/evaluate/{scan}/runs/20261117-101500", headers=_cookie())[1])["pass_rate"] == 100.0
    for bad in ("..", "..%2F..%2Fcases.json", "20261117-101501", "x"):
        assert _req(srv, f"/api/evaluate/{scan}/runs/{bad}", headers=_cookie())[0] == 404
    assert _req(srv, "/api/evaluate/nope/cases", headers=_cookie())[0] == 404


def test_only_the_apps_own_page_can_confirm_an_endpoint(server: tuple[AppServer, str, Path]) -> None:
    srv, scan, out = server
    path = f"/api/evaluate/{scan}/confirm"
    assert _req(srv, path, "POST", {"feature": "Refund agent"}, {"Content-Type": "application/json"})[0] == 401  # no cookie
    assert _req(srv, path, "POST", {"feature": "Refund agent"}, {"Content-Type": "application/json", "Origin": "http://evil.example", **_cookie()})[0] == 403
    assert _req(srv, path, "POST", {"feature": "Nope"}, {"Content-Type": "application/json", **_cookie()})[0] == 404
    status, body, _ = _req(srv, path, "POST", {"feature": "Refund agent"}, {"Content-Type": "application/json", **_cookie()})
    assert status == 200 and json.loads(body) == {"feature": "Refund agent", "confirmed": True}
    assert EvalCaseSet.model_validate_json((out / FOLDER / CASES).read_text(encoding="utf-8")).endpoints[0].confirmed
