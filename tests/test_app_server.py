import json
import threading
import urllib.error
import urllib.request
from collections.abc import Iterator
from pathlib import Path

import pytest

from vibesecure.cli import runs
from vibesecure.cli.app_server import COOKIE, AppServer


def make_scan(root: Path, name: str = "out") -> Path:
    out = root / name
    out.mkdir()
    (out / "report.json").write_text(json.dumps({"target": "x"}), encoding="utf-8")
    (out / "summary.json").write_text(json.dumps({"headline": "h"}), encoding="utf-8")
    return out


def test_record_run_lists_newest_first_and_replaces_the_same_folder(tmp_path: Path) -> None:
    cache = tmp_path / "cache"
    first, second = make_scan(tmp_path, "a"), make_scan(tmp_path, "b")
    runs.record_run(first, Path("repo-one"), "issues_found", "t", {"high": 2}, cache)
    runs.record_run(second, Path("repo-two"), "no_issues_found", "t", {}, cache)
    runs.record_run(first, Path("repo-one"), "issues_found", "t", {"high": 3}, cache)
    listed = runs.list_runs(cache)
    assert [r["repo"] for r in listed] == ["repo-one", "repo-two"]
    assert listed[0]["counts"] == {"high": 3}


def test_list_runs_drops_a_deleted_scan_folder_and_survives_a_damaged_file(tmp_path: Path) -> None:
    cache = tmp_path / "cache"
    out = make_scan(tmp_path)
    runs.record_run(out, Path("r"), "incomplete", "t", {}, cache)
    (out / "report.json").unlink()
    assert runs.list_runs(cache) == []
    (cache / runs.RUNS_FILE).write_text("{not json", encoding="utf-8")
    assert runs.list_runs(cache) == []


@pytest.fixture
def server(tmp_path: Path) -> Iterator[tuple[AppServer, str]]:
    cache = tmp_path / "cache"
    out = make_scan(tmp_path)
    runs.record_run(out, Path("repo"), "issues_found", "t", {}, cache)
    srv = AppServer(0, "secret-token", cache)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield srv, runs.run_id(out)
    srv.shutdown()
    srv.server_close()


def get(srv: AppServer, path: str, headers: dict[str, str] | None = None) -> tuple[int, bytes, dict[str, str]]:
    req = urllib.request.Request(f"http://127.0.0.1:{srv.server_address[1]}{path}", headers=headers or {})
    try:
        with urllib.request.urlopen(req) as resp:
            return resp.status, resp.read(), dict(resp.headers)
    except urllib.error.HTTPError as err:
        return err.code, err.read(), dict(err.headers)


def test_no_token_is_refused_and_the_token_in_the_address_sets_a_cookie(server: tuple[AppServer, str]) -> None:
    srv, rid = server
    assert get(srv, "/api/runs")[0] == 401
    status, body, headers = get(srv, "/api/runs?t=secret-token")
    assert status == 200 and json.loads(body)[0]["id"] == rid
    assert COOKIE in headers["Set-Cookie"] and "HttpOnly" in headers["Set-Cookie"]
    assert get(srv, "/api/runs", {"Cookie": f"{COOKIE}=secret-token"})[0] == 200
    assert get(srv, "/api/runs", {"Cookie": f"{COOKIE}=wrong"})[0] == 401


def test_a_foreign_host_header_is_refused(server: tuple[AppServer, str]) -> None:
    srv, _ = server
    assert get(srv, "/api/runs?t=secret-token", {"Host": "evil.example"})[0] == 403


def test_files_are_served_by_fixed_key_only(server: tuple[AppServer, str]) -> None:
    srv, rid = server
    cookie = {"Cookie": f"{COOKIE}=secret-token"}
    assert json.loads(get(srv, f"/api/runs/{rid}/summary", cookie)[1]) == {"headline": "h"}
    assert get(srv, f"/api/runs/{rid}/pending", cookie)[0] == 404  # a known key whose file the scan did not write
    assert get(srv, f"/api/runs/{rid}/..%2Freport.json", cookie)[0] == 404
    assert get(srv, f"/api/runs/{rid}/graph.db", cookie)[0] == 404  # the database is never handed out
    assert get(srv, "/api/runs/nope/summary", cookie)[0] == 404


def test_the_page_and_its_files_need_the_token_and_load_nothing_from_outside(server: tuple[AppServer, str]) -> None:
    srv, _ = server
    assert get(srv, "/")[0] == 401
    status, body, headers = get(srv, "/?t=secret-token")
    assert status == 200 and b"VibeSecure" in body
    assert "script-src 'self'" in headers["Content-Security-Policy"] and "frame-ancestors 'none'" in headers["Content-Security-Policy"]
    cookie = {"Cookie": f"{COOKIE}=secret-token"}
    for path in ("/app.js", "/app.css", "/mark.svg"):
        assert get(srv, path, cookie)[0] == 200
    assert get(srv, "/index.html", cookie)[0] == 404  # only the listed paths exist
    assert get(srv, "/../pyproject.toml", cookie)[0] == 404


def put(srv: AppServer, body: object, headers: dict[str, str] | None = None) -> int:
    base = {"Content-Type": "application/json", "Cookie": f"{COOKIE}=secret-token", **(headers or {})}
    req = urllib.request.Request(f"http://127.0.0.1:{srv.server_address[1]}/api/settings", data=json.dumps(body).encode(), method="PUT", headers=base)
    try:
        with urllib.request.urlopen(req) as resp:
            return resp.status
    except urllib.error.HTTPError as err:
        return err.code


def test_settings_are_clamped_and_a_damaged_file_gives_the_defaults(tmp_path: Path) -> None:
    from vibesecure.cli.settings import SETTINGS_FILE, load_settings, save_settings

    assert load_settings(tmp_path) == {"scan_cap_usd": 2.0, "chat_cap_usd": 0.5, "chat_route": "agent"}
    saved = save_settings(tmp_path, {"scan_cap_usd": 99, "chat_cap_usd": -3, "chat_route": "other", "extra": 1})
    assert saved == {"scan_cap_usd": 10.0, "chat_cap_usd": 0.0, "chat_route": "agent"}
    assert save_settings(tmp_path, {"chat_route": "key", "scan_cap_usd": True})["chat_route"] == "key"  # a boolean is not a number
    (tmp_path / SETTINGS_FILE).write_text("{not json", encoding="utf-8")
    assert load_settings(tmp_path)["scan_cap_usd"] == 2.0


def test_settings_can_be_saved_only_by_the_apps_own_page(server: tuple[AppServer, str]) -> None:
    srv, _ = server
    assert put(srv, {"scan_cap_usd": 5}) == 200
    status, body, _ = get(srv, "/api/settings", {"Cookie": f"{COOKIE}=secret-token"})
    assert status == 200 and json.loads(body)["scan_cap_usd"] == 5.0 and "OPENROUTER" not in body.decode()
    assert put(srv, {"scan_cap_usd": 1}, {"Cookie": ""}) == 401  # no cookie
    assert put(srv, {"scan_cap_usd": 1}, {"Origin": "http://evil.example"}) == 403  # another site
    assert put(srv, {"scan_cap_usd": 1}, {"Content-Type": "text/plain"}) == 403  # not a JSON request
    assert put(srv, ["not", "an", "object"]) == 400
    assert json.loads(get(srv, "/api/settings", {"Cookie": f"{COOKIE}=secret-token"})[1])["scan_cap_usd"] == 5.0
