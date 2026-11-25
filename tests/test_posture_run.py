"""One Posture run, offline: it refuses to start without a current Ship run, saves the scorecard, shows the previous
run's score, and the CLI prints the unprotected controls."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

import pytest

from vibesecure.improve import posture, prompts, ship

from tests.test_ship_run import AGENT, _no_network, _site, scanned  # noqa: F401  (the fixture)


def _ship(scanned: Path, tmp_path: Path) -> None:
    script = tmp_path / "agent.py"
    script.write_text(f"SHIP = {prompts.SHIP!r}\n" + AGENT, encoding="utf-8")
    ship.run(scanned, say=lambda s: None, cache_dir=tmp_path / "cache", fetch=_no_network, exe=sys.executable,
             agent_args=(str(script),), get=_site, use_agent=True)  # fmt: skip


def test_posture_needs_a_current_ship_run(scanned: Path, tmp_path: Path) -> None:  # noqa: F811
    with pytest.raises(posture.PostureError, match="run Ship first"):
        posture.run(scanned, tmp_path / "cache", say=lambda s: None, use_agent=False)
    _ship(scanned, tmp_path)
    (tmp_path / "app" / "server.py").write_text("def admin():\n    return []\n", encoding="utf-8")
    with pytest.raises(posture.PostureError, match="older code"):
        posture.run(scanned, tmp_path / "cache", say=lambda s: None, use_agent=False)
    assert posture.runs(scanned) == []  # nothing saved when it cannot start


def test_a_run_is_saved_and_shows_the_previous_score(scanned: Path, tmp_path: Path) -> None:  # noqa: F811
    _ship(scanned, tmp_path)
    first = posture.run(scanned, tmp_path / "cache", say=lambda s: None, use_agent=False)
    controls = {c["control"]: c for c in first["scorecard"]["controls"]}
    assert len(controls) == 40 and controls["C01"]["state"] == "unprotected"
    assert controls["C01"]["title"] == "Admin and internal routes need a login" and controls["C01"]["group"] == "access"
    assert first["previous_score"] is None and first["current"]
    plan = first["roadmap"]
    assert plan["ordered_by"] == "code" and plan["steps"][0]["controls"] == ["C01"] and plan["steps"][0]["tier"] == 1
    assert "Admin and internal routes need a login" in plan["steps"][0]["fix_prompt"]
    assert first["agent"].startswith("not run")
    second = posture.run(scanned, tmp_path / "cache", say=lambda s: None, use_agent=False)
    assert second["previous"] == first["id"] and second["previous_score"] == first["scorecard"]["score"]["percent"]
    assert first["since"] is None and second["since"] == {"controls": [], "new_findings": [], "gone_findings": []}
    assert [x["id"] for x in second["scores"]] == [first["id"], second["id"]] and [x["id"] for x in first["scores"]] == [first["id"]]
    assert posture.runs(scanned) == [second["id"], first["id"]]
    assert posture.view(scanned, "../../etc") is None


def test_the_cli_runs_posture(scanned: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str],  # noqa: F811
                              monkeypatch: pytest.MonkeyPatch) -> None:  # fmt: skip
    from vibesecure.cli import main as cli

    monkeypatch.setattr(posture.agent_runner, "available", lambda name: False)
    assert cli.main(["posture", str(scanned)]) == 2
    assert "run Ship first" in capsys.readouterr().err
    _ship(scanned, tmp_path)
    assert cli.main(["posture", str(scanned)]) == 0
    out = capsys.readouterr().out
    assert "unprotected: C01 Admin and internal routes need a login" in out and "Posture: " in out
    assert "Next (ordered by code):\n  1. Admin and internal routes need a login" in out


def test_the_app_serves_posture_runs_and_refuses_a_job_before_ship(scanned: Path, tmp_path: Path) -> None:  # noqa: F811
    import json
    import threading
    import urllib.error
    import urllib.request

    from vibesecure.cli import runs
    from vibesecure.cli.app_server import COOKIE, AppServer

    srv = AppServer(0, "tok", tmp_path / "cache")
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{srv.server_address[1]}"
    scan_id = runs.run_id(scanned)

    def call(path: str, body: object | None = None) -> tuple[int, Any]:
        data = json.dumps(body).encode() if body is not None else None
        h = {"Cookie": f"{COOKIE}=tok", **({"Content-Type": "application/json", "Origin": base} if body is not None else {})}
        req = urllib.request.Request(base + path, data=data, headers=h, method="POST" if body is not None else "GET")
        try:
            with urllib.request.urlopen(req) as r:
                return r.status, json.loads(r.read())
        except urllib.error.HTTPError as e:
            return e.code, json.loads(e.read() or b"{}")

    try:
        status, got = call("/api/jobs", {"kind": "posture", "scan": scan_id})
        assert status == 400 and "run Ship first" in got["error"]
        _ship(scanned, tmp_path)
        shown = posture.run(scanned, tmp_path / "cache", say=lambda s: None, use_agent=False)
        status, listing = call("/api/posture")
        score = shown["scorecard"]["score"]
        assert status == 200 and listing[0]["runs"] == [{"id": shown["id"], "score": score["percent"], "unprotected": score["unprotected"]}]
        path = f"/api/posture/{scan_id}/runs/{shown['id']}"
        status, got = call(path)
        assert status == 200 and len(got["scorecard"]["controls"]) == 40 and got["roadmap"]["steps"]
        assert call(f"/api/posture/{scan_id}/runs/20990101-000000")[0] == 404
        assert call(f"/api/posture/{scan_id}/runs/..%2F..")[0] == 404
        assert call(path + "/freshness")[1]["current"] is True
        req = urllib.request.Request(base + path + "/aibom.cdx.json", headers={"Cookie": f"{COOKIE}=tok"})
        with urllib.request.urlopen(req) as r:
            assert "attachment" in r.headers["Content-Disposition"] and json.loads(r.read())["bomFormat"] == "CycloneDX"
        assert call(f"/api/posture/{scan_id}/runs/20990101-000000/aibom.cdx.json")[0] == 404
        for doc, head in (("scorecard", "# Security posture"), ("runbook", "# Incident runbook"), ("threat-model", "# Threat model")):
            req = urllib.request.Request(base + path + f"/{doc}.md", headers={"Cookie": f"{COOKIE}=tok"})
            with urllib.request.urlopen(req) as r:
                assert r.headers["Content-Type"].startswith("text/markdown") and r.read().decode().startswith(head)
        assert call(path + "/other.md")[0] == 404 and call(f"/api/posture/{scan_id}/runs/20990101-000000/runbook.md")[0] == 404
    finally:
        srv.shutdown()
        srv.server_close()


POSTURE_AGENT = r'''
import json, sys, pathlib
task = sys.stdin.read()
assert task.startswith(POSTURE)
ctx = json.loads(pathlib.Path("context.json").read_text())
ids = [s["control"] for s in ctx["roadmap"]]
steps = [{"controls": [c]} for c in ids]
steps[0] = {"controls": ["C01"], "note": "The admin route is open to anyone.", "quotes": [{"file": "server.py", "quote": "def admin():"}]}
assert ctx["aibom"]["found_by_code"] == [] and "libraries" in ctx["aibom"]
aibom = [{"kind": "tool", "name": "users", "purpose": "lists every user", "quotes": [{"file": "server.py", "quote": "return users()"}]}]
assert ctx["runbook"]["keys"] == [] and ctx["runbook"]["kill_switch_by_ship"] is not None
book = {"switches": [{"feature": "users tool", "how": "Nothing turns it off.", "exists": False,
                      "quotes": [{"file": "server.py", "quote": "return users()"}]}]}
tm = {"boundaries": [{"name": "caller to admin route", "between": "anyone and the user list", "quotes": [{"file": "server.py", "quote": "def admin():"}]}]}
pathlib.Path("answers.json").write_text(json.dumps({"roadmap": steps, "aibom": aibom, "runbook": book, "threat_model": tm}))
print(json.dumps({"type": "result", "result": "done", "total_cost_usd": 0.01, "num_turns": 1, "usage": {"output_tokens": 5}}))
'''


def test_the_agent_orders_the_roadmap_and_code_keeps_its_checked_note(scanned: Path, tmp_path: Path) -> None:  # noqa: F811
    _ship(scanned, tmp_path)
    script = tmp_path / "posture_agent.py"
    script.write_text(f"POSTURE = {prompts.POSTURE!r}\n" + POSTURE_AGENT, encoding="utf-8")
    shown = posture.run(scanned, tmp_path / "cache", say=lambda s: None, exe=sys.executable, agent_args=(str(script),), use_agent=True)
    plan = shown["roadmap"]
    assert shown["agent"] == "done" and plan["ordered_by"] == "agent" and plan["dropped"] == []
    assert plan["steps"][0]["note"] == "The admin route is open to anyone."
    assert plan["steps"][0]["quotes"] == [{"file": "server.py", "quote": "def admin():"}]
    assert shown["usage"]["cost_usd"] == 0.01
    [tool] = shown["aibom"]["components"]
    assert tool["kind"] == "tool" and tool["by"] == "agent" and tool["purpose"] == "lists every user"
    cdx = json.loads((scanned / "posture" / "runs" / shown["id"] / posture.CYCLONEDX).read_text(encoding="utf-8"))
    assert cdx["components"][0]["name"] == "users" and shown["has_cyclonedx"]
    [switch] = shown["runbook"]["switches"]
    assert switch["feature"] == "users tool" and switch["exists"] is False and switch["by"] == "agent"
    assert [b["name"] for b in shown["threat_model"]["boundaries"]] == ["caller to admin route"]
    assert shown["threat_model"]["review_ran"] is False
