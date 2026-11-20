"""One Ship run end to end (step 7), offline: a real scan with no network, then Ship with a stand-in agent and a stand-in
deployed site. The saved run, the verdict built again on reading, the person's two writes, the CLI and the app's job."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

from vibesecure.cli.main import scan
from vibesecure.improve import probe, prompts, ship
from vibesecure.l0.binaries import DownloadFailed
from vibesecure.schema.ship import Verdict


def _no_network(url: str, dest: Path) -> None:
    raise DownloadFailed("network disabled in tests")


AGENT = r'''
import json, sys, pathlib
task = sys.stdin.read()
assert task.startswith(SHIP)
pathlib.Path("answers.json").write_text(json.dumps({
    "items": [{"item": "W11", "state": "failed", "reason": "the admin route has no auth",
               "quotes": [{"file": "server.py", "quote": "def admin():"}]}],
    "concerns": [{"title": "Debug endpoint", "explanation": "It lists every user.", "blocking": True,
                  "quotes": [{"file": "server.py", "quote": "return users()"}]}],
    "explanation": "Lock the admin route first."}))
print(json.dumps({"type": "result", "result": "done", "total_cost_usd": 0.02, "num_turns": 2, "usage": {"output_tokens": 9}}))
'''


@pytest.fixture
def scanned(tmp_path: Path) -> Path:
    repo = tmp_path / "app"
    repo.mkdir()
    (repo / "server.py").write_text("def admin():\n    return users()\n", encoding="utf-8")
    out = tmp_path / "out"
    scan(repo, out, cache_dir=tmp_path / "cache", fetch=_no_network, draw_map=False, review=False)
    return out


def _site(url: str, method: str = "GET", headers: dict[str, str] | None = None) -> probe.Response:
    return probe.Response(url, 404)


def test_a_run_saves_everything_and_the_verdict_follows_the_persons_writes(scanned: Path, tmp_path: Path) -> None:
    script = tmp_path / "agent.py"
    script.write_text(f"SHIP = {prompts.SHIP!r}\n" + AGENT, encoding="utf-8")
    shown = ship.run(scanned, say=lambda s: None, cache_dir=tmp_path / "cache", fetch=_no_network, exe=sys.executable,
                     agent_args=(str(script),), get=_site, use_agent=True)  # fmt: skip
    items = {i["item"]: i for i in shown["items"]}
    assert len(items) == 31 and items["W11"]["state"] == "failed" and items["W11"]["blocks"]
    assert items["I1"]["state"] == "not_checked"  # OSV could not be fetched offline
    assert items["W4"]["state"] == "not_checked"  # no URL given
    v = shown["verdict"]
    assert v["verdict"] == Verdict.NO_GO and v["repository_only"]
    assert any(b.startswith("W11:") for b in v["rule_blockers"])
    assert shown["explanation"] == "Lock the admin route first." and shown["usage"]["cost_usd"] == 0.02
    rid = shown["id"]
    assert ship.runs(scanned) == [rid]
    [listed] = ship.overview(tmp_path / "cache")
    assert listed["runs"] == [{"id": rid, "verdict": "no_go", "repository_only": True, "url": None}]
    # the person dismisses the agent's blocker with a reason; the rule's blocker stays
    [concern] = shown["concerns"]
    with pytest.raises(ValueError):
        ship.dismiss(scanned, rid, "not-a-concern", "x")
    after = ship.dismiss(scanned, rid, concern["id"], "only reachable on the VPN")
    assert after["concerns"][0]["dismissed"]["reason"] == "only reachable on the VPN"
    assert after["verdict"]["agent_blockers"] == [] and after["verdict"]["verdict"] == Verdict.NO_GO
    with pytest.raises(ValueError):
        ship.mark_rotated(scanned, rid, "f" * 64)  # not a key this run lists
    assert ship.view(scanned, "../../etc") is None


def test_a_bad_address_or_a_supabase_url_without_a_key_is_refused_before_anything_runs(scanned: Path) -> None:
    with pytest.raises(ValueError):
        ship.run(scanned, url="ftp://x", say=lambda s: None)
    with pytest.raises(ship.ShipError, match="anon key"):
        ship.run(scanned, supabase_url="https://abc.supabase.co", say=lambda s: None)
    assert ship.runs(scanned) == []


def test_without_claude_code_the_agent_items_are_not_checked_and_the_verdict_is_not_ready(scanned: Path, tmp_path: Path) -> None:
    shown = ship.run(scanned, say=lambda s: None, cache_dir=tmp_path / "cache", fetch=_no_network, get=_site, use_agent=False)
    assert shown["agent"].startswith("not run")
    assert shown["verdict"]["verdict"] == Verdict.NOT_READY
    assert any(n.startswith("W11: not checked") for n in shown["verdict"]["not_checked"])


def test_the_cli_runs_ship_and_exits_by_verdict(scanned: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch) -> None:
    from vibesecure.cli import main as cli

    monkeypatch.setattr(ship.agent_runner, "available", lambda name: False)
    monkeypatch.setattr(ship.infra, "run_osv", lambda repo, work, cache, fetch=None: ship.infra.run_l0(repo, work, cache, fetch=_no_network, only=["osv-scanner"]))
    assert cli.main(["ship", str(scanned)]) == 3  # not ready to call
    assert "Ship: not-ready (repository only" in capsys.readouterr().out
    assert cli.main(["ship", str(scanned), "--url", "ftp://nope"]) == 2


def test_the_apps_ship_job_keeps_the_anon_key_out_of_the_command(tmp_path: Path) -> None:
    from vibesecure.cli import jobs

    seen: dict[str, object] = {}

    class Fake:
        def __init__(self, argv: list[str], **kw: object) -> None:
            seen["argv"], seen["env"] = argv, kw.get("env")
            self.stdout = iter(())
            self.pid = 1

        def poll(self) -> int:
            return 0

        def wait(self, timeout: float | None = None) -> int:
            return 0

    import subprocess

    real = subprocess.Popen
    subprocess.Popen = Fake  # type: ignore[assignment,misc]
    try:
        job = jobs.Jobs(cmd=["vs"]).start("ship", ["ship", "/out", "--supabase-url", "https://abc.supabase.co"], "app", "s",
                                          secret_env={"VIBESECURE_SUPABASE_ANON_KEY": "anon-123"})  # fmt: skip
    finally:
        subprocess.Popen = real  # type: ignore[misc]
    assert "anon-123" not in json.dumps(job.state()) and "anon-123" not in " ".join(seen["argv"])  # type: ignore[arg-type]
    assert seen["env"]["VIBESECURE_SUPABASE_ANON_KEY"] == "anon-123"  # type: ignore[index]


def test_the_app_serves_ship_runs_and_takes_the_persons_writes_only_from_its_own_page(scanned: Path, tmp_path: Path) -> None:
    import threading
    import urllib.error
    import urllib.request

    from vibesecure.cli import runs
    from vibesecure.cli.app_server import COOKIE, AppServer

    script = tmp_path / "agent.py"
    script.write_text(f"SHIP = {prompts.SHIP!r}\n" + AGENT, encoding="utf-8")
    shown = ship.run(scanned, say=lambda s: None, cache_dir=tmp_path / "cache", fetch=_no_network, exe=sys.executable,
                     agent_args=(str(script),), get=_site, use_agent=True)  # fmt: skip
    srv = AppServer(0, "tok", tmp_path / "cache")
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{srv.server_address[1]}"
    scan_id = runs.run_id(scanned)

    def call(path: str, body: object | None = None, headers: dict[str, str] | None = None) -> tuple[int, object]:
        data = json.dumps(body).encode() if body is not None else None
        h = {"Cookie": f"{COOKIE}=tok", **({"Content-Type": "application/json", "Origin": base} if body is not None else {}), **(headers or {})}
        req = urllib.request.Request(base + path, data=data, headers=h, method="POST" if body is not None else "GET")
        try:
            with urllib.request.urlopen(req) as r:
                return r.status, json.loads(r.read())
        except urllib.error.HTTPError as e:
            return e.code, json.loads(e.read() or b"{}")

    try:
        status, listing = call("/api/ship")
        assert status == 200 and listing[0]["runs"][0]["id"] == shown["id"]  # type: ignore[index]
        path = f"/api/ship/{scan_id}/runs/{shown['id']}"
        status, got = call(path)
        assert status == 200 and got["verdict"]["verdict"] == "no_go"  # type: ignore[index]
        assert call(f"/api/ship/{scan_id}/runs/..%2F..")[0] == 404
        assert call(path + "/freshness")[1]["current"] is True  # type: ignore[index]
        concern = shown["concerns"][0]["id"]
        # another site's page cannot dismiss a blocker
        assert call(path + "/dismiss", {"concern": concern, "reason": "x"}, {"Origin": "https://evil.example"})[0] == 403
        assert call(path + "/dismiss", {"concern": concern, "reason": ""})[0] == 400
        status, after = call(path + "/dismiss", {"concern": concern, "reason": "internal only"})
        assert status == 200 and after["concerns"][0]["dismissed"]["reason"] == "internal only"  # type: ignore[index]
    finally:
        srv.shutdown()
        srv.server_close()
