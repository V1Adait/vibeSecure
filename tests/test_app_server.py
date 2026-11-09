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


def post(srv: AppServer, rid: str, path: str, body: object, headers: dict[str, str] | None = None) -> tuple[int, dict]:  # type: ignore[type-arg]
    base = {"Content-Type": "application/json", "Cookie": f"{COOKIE}=secret-token", **(headers or {})}
    req = urllib.request.Request(f"http://127.0.0.1:{srv.server_address[1]}/api/runs/{rid}{path}", data=json.dumps(body).encode(), method="POST", headers=base)
    try:
        with urllib.request.urlopen(req) as resp:
            return resp.status, json.loads(resp.read())
    except urllib.error.HTTPError as err:
        return err.code, json.loads(err.read())


def test_a_question_goes_to_the_agent_queue_and_the_reply_comes_back_through_the_page(server: tuple[AppServer, str]) -> None:
    from vibesecure.cli import chats

    srv, rid = server
    status, chat = post(srv, rid, "/chats", {"text": "What matters most?"})
    assert status == 200 and chat["route"] == "agent" and chat["messages"][0]["text"] == "What matters most?"
    out = Path(str(runs.find_run(rid, srv.cache_dir)["path"]))  # type: ignore[index]
    assert chats.next_open(out, srv.cache_dir)["question"] == "What matters most?"  # type: ignore[index]
    chats.reply(out, chat["id"], "Look at orders.", "agent", srv.cache_dir)  # what the MCP tool or `review chat --reply` does
    got = json.loads(get(srv, f"/api/runs/{rid}/chats/{chat['id']}", {"Cookie": f"{COOKIE}=secret-token"})[1])
    assert got["messages"][-1] == {**got["messages"][-1], "role": "assistant", "text": "Look at orders.", "by": "agent"}
    assert json.loads(get(srv, f"/api/runs/{rid}/chats", {"Cookie": f"{COOKIE}=secret-token"})[1])[0]["waiting"] is False


def test_chat_writes_need_the_cookie_the_apps_own_origin_json_and_a_real_conversation(server: tuple[AppServer, str]) -> None:
    srv, rid = server
    assert post(srv, rid, "/chats", {"text": "q"}, {"Cookie": ""})[0] == 401
    assert post(srv, rid, "/chats", {"text": "q"}, {"Origin": "http://evil.example"})[0] == 403
    assert post(srv, rid, "/chats", {"text": ""})[0] == 400
    assert post(srv, rid, "/chats", {"text": "q", "conversation_id": "../../x"})[0] == 400
    assert post(srv, "nope", "/chats", {"text": "q"})[0] == 404
    assert get(srv, f"/api/runs/{rid}/chats/..%2F..%2Fx", {"Cookie": f"{COOKIE}=secret-token"})[0] == 404
    assert get(srv, f"/api/runs/{rid}/chats")[0] == 401


def test_the_key_route_is_refused_with_no_key_and_nothing_is_queued(server: tuple[AppServer, str], monkeypatch: pytest.MonkeyPatch) -> None:
    from vibesecure.cli.settings import save_settings

    srv, rid = server
    monkeypatch.delenv("OPENROUTER_API_KEY", raising=False)
    save_settings(srv.cache_dir, {"chat_route": "key"})  # type: ignore[arg-type]
    assert post(srv, rid, "/chats", {"text": "q"}) == (409, {"error": "no_key"})
    assert json.loads(get(srv, f"/api/runs/{rid}/chats", {"Cookie": f"{COOKIE}=secret-token"})[1]) == []


def test_a_single_question_can_pick_its_route_without_changing_the_default(server: tuple[AppServer, str], monkeypatch: pytest.MonkeyPatch) -> None:
    srv, rid = server
    monkeypatch.delenv("OPENROUTER_API_KEY", raising=False)
    assert post(srv, rid, "/chats", {"text": "q", "route": "key"}) == (409, {"error": "no_key"})  # asked for the key, there is none
    status, chat = post(srv, rid, "/chats", {"text": "q", "route": "nonsense"})
    assert status == 200 and chat["route"] == "agent"  # an unknown route falls back to the saved default
    monkeypatch.setenv("OPENROUTER_API_KEY", "k")
    status, other = post(srv, rid, "/chats", {"text": "q2", "route": "key"})
    assert status == 200 and other["route"] == "key"
    assert json.loads(get(srv, "/api/settings", {"Cookie": f"{COOKIE}=secret-token"})[1])["chat_route"] == "agent"


def test_the_key_route_streams_stores_the_answer_traces_it_and_will_not_answer_twice(server: tuple[AppServer, str], monkeypatch: pytest.MonkeyPatch) -> None:
    import vibesecure.model.adapter as adapter_module
    from vibesecure.cli import chats, memory
    from vibesecure.model.budget import Usage

    class FakeOpenRouter:
        def stream_text(self, model: str, system: str, user: str, n: int):  # type: ignore[no-untyped-def]
            if "pick out lasting notes" in system:
                yield "- Uses Supabase"
            else:
                yield "Fix the "
                yield "orders route."
            yield Usage(input_tokens=80, output_tokens=12, cost_usd=0.003)

    monkeypatch.setenv("OPENROUTER_API_KEY", "not-a-real-key")
    monkeypatch.setattr(adapter_module, "OpenRouterAdapter", FakeOpenRouter)
    srv, rid = server
    _, chat = post(srv, rid, "/chats", {"text": "Remember that we use Supabase. What is worst?", "route": "key"})
    cookie = {"Cookie": f"{COOKIE}=secret-token"}
    status, body, headers = get(srv, f"/api/runs/{rid}/chats/{chat['id']}/stream", cookie)
    events = [json.loads(line[6:]) for line in body.decode().splitlines() if line.startswith("data: ")]
    assert status == 200 and headers["Content-Type"].startswith("text/event-stream")
    assert [e for e in events if "delta" in e] == [{"delta": "Fix the "}, {"delta": "orders route."}] and events[-1] == {"done": "Fix the orders route."}
    out = Path(str(runs.find_run(rid, srv.cache_dir)["path"]))  # type: ignore[index]
    assert chats.get(out, chat["id"], srv.cache_dir)["messages"][-1]["by"] == "model"
    assert [(c["kind"], c["outcome"], c["cost_usd"]) for c in chats.calls(out, chat["id"], srv.cache_dir)] == [("answer", "answered", 0.003), ("memory", "answered", 0.003)]
    assert [p["text"] for p in memory.pending(srv.cache_dir)] == ["Uses Supabase"]
    assert get(srv, f"/api/runs/{rid}/chats/{chat['id']}/stream", cookie)[0] == 409  # already answered: nothing to stream


def test_the_launch_route_streams_an_agents_answer_and_traces_it_with_the_cost_it_reports(server: tuple[AppServer, str], monkeypatch: pytest.MonkeyPatch) -> None:
    from vibesecure.cli import agent_runner, chats

    def fake_run(name, prompt, cwd, **_):  # type: ignore[no-untyped-def]
        assert name == "claude-code" and "orders" in prompt and "untrusted data" in prompt
        yield {"delta": "Fix "}
        yield {"delta": "orders."}
        yield {"final": "Fix orders.", "cost_usd": 0.04, "input_tokens": 2, "output_tokens": 9}

    srv, rid = server
    monkeypatch.setattr(agent_runner, "available", lambda _n: False)
    assert post(srv, rid, "/chats", {"text": "q", "route": "launch"}) == (409, {"error": "no_agent"})
    monkeypatch.setattr(agent_runner, "available", lambda _n: True)
    monkeypatch.setattr(agent_runner, "run", fake_run)
    _, chat = post(srv, rid, "/chats", {"text": "Which orders route is worst?", "route": "launch"})
    assert chat["route"] == "launch" and chats.next_open(Path(str(runs.find_run(rid, srv.cache_dir)["path"])), srv.cache_dir) is None  # type: ignore[index]  # the waiting-tool route never sees it
    cookie = {"Cookie": f"{COOKIE}=secret-token"}
    _, body, _ = get(srv, f"/api/runs/{rid}/chats/{chat['id']}/stream", cookie)
    events = [json.loads(line[6:]) for line in body.decode().splitlines() if line.startswith("data: ")]
    assert events == [{"delta": "Fix "}, {"delta": "orders."}, {"done": "Fix orders."}]
    out = Path(str(runs.find_run(rid, srv.cache_dir)["path"]))  # type: ignore[index]
    assert chats.get(out, chat["id"], srv.cache_dir)["messages"][-1]["by"] == "claude-code"
    call = chats.calls(out, chat["id"], srv.cache_dir)[0]
    assert (call["route"], call["model"], call["outcome"], call["cost_usd"], call["input_tokens"]) == ("launch", "claude-code", "answered", 0.04, 2) and call["seconds"] is not None


def make_graph(out: Path) -> None:
    import sqlite3

    con = sqlite3.connect(out / "graph.db")
    con.executescript(
        "CREATE TABLE nodes (id TEXT PRIMARY KEY, type TEXT NOT NULL, name TEXT NOT NULL, data TEXT NOT NULL);"
        "CREATE TABLE edges (source TEXT NOT NULL, target TEXT NOT NULL, type TEXT NOT NULL, data TEXT NOT NULL, PRIMARY KEY (source, target, type));"
        "CREATE TABLE findings (id TEXT PRIMARY KEY, check_id TEXT NOT NULL, data TEXT NOT NULL);"
        "CREATE TABLE node_findings (node_id TEXT NOT NULL, finding_id TEXT NOT NULL, PRIMARY KEY (node_id, finding_id));"
        "INSERT INTO nodes VALUES ('app/a.py::<module>','Module','app/a.py','{}'), ('app/a.py::call#llm_call:x','LLMCall','x','{}'), ('pkg:pypi/openai','Package','openai','{}'), ('lonely.py::<module>','Module','lonely.py','{}'), ('app/b.py::<module>','Module','app/b.py','{}'), ('x.py::<module>','Module','x.py','{}'), ('y.py::<module>','Module','y.py','{}');"
        "INSERT INTO edges VALUES ('app/a.py::<module>','pkg:pypi/openai','imports','{}'), ('app/b.py::<module>','pkg:pypi/openai','imports','{}'), ('x.py::<module>','y.py::<module>','imports','{}');"
        "INSERT INTO findings VALUES ('f1','c','{\"severity\":\"high\",\"title\":\"Key in code\"}');"
        "INSERT INTO node_findings VALUES ('app/a.py::call#llm_call:x','f1');"
    )
    con.commit()
    con.close()


def test_the_graph_map_is_a_bounded_slice_with_findings_clusters_and_no_loose_nodes(tmp_path: Path) -> None:
    from vibesecure.report.graph_map import build_map

    out = make_scan(tmp_path)
    make_graph(out)
    data = build_map(out / "graph.db", min_group=4)
    ids = {n["id"] for n in data["nodes"]}
    assert "lonely.py::<module>" not in ids  # nothing links to it: it would float on its own
    assert not ({"x.py::<module>", "y.py::<module>"} & ids)  # a linked pair is still a group of two: too small to draw
    assert {"app/a.py::<module>", "pkg:pypi/openai", "app/a.py::call#llm_call:x"} <= ids
    hit = next(n for n in data["nodes"] if n["id"] == "app/a.py::call#llm_call:x")
    assert (hit["severity"], hit["findings"], hit["titles"]) == ("high", 1, ["Key in code"])
    assert data["members"] == [{"s": "app/a.py::<module>", "t": "app/a.py::call#llm_call:x", "type": "in"}]  # a file's members hang from its module
    assert data["type_counts"]["Module"] == 5 and data["totals"]["nodes"] == 7 and data["totals"]["shown_nodes"] == 4  # the legend shows real counts
    assert len(build_map(out / "graph.db", max_nodes=2, min_group=4)["nodes"]) == 0  # under a small cap nothing is left that forms a group


def test_the_focused_view_keeps_tools_gates_and_untrusted_paths_and_docs_site_packages_are_left_out(tmp_path: Path) -> None:
    import sqlite3

    from vibesecure.report.graph_map import build_map

    out = tmp_path / "scan"
    out.mkdir()
    con = sqlite3.connect(out / "graph.db")
    con.executescript(
        "CREATE TABLE nodes (id TEXT PRIMARY KEY, type TEXT NOT NULL, name TEXT NOT NULL, data TEXT NOT NULL);"
        "CREATE TABLE edges (source TEXT NOT NULL, target TEXT NOT NULL, type TEXT NOT NULL, data TEXT NOT NULL, PRIMARY KEY (source, target, type));"
        "CREATE TABLE findings (id TEXT PRIMARY KEY, check_id TEXT NOT NULL, data TEXT NOT NULL);"
        "CREATE TABLE node_findings (node_id TEXT NOT NULL, finding_id TEXT NOT NULL, PRIMARY KEY (node_id, finding_id));"
        "INSERT INTO nodes VALUES ('app/h.py::handler','Function','handler','{}'), ('app/h.py::call#llm_call:x','LLMCall','x','{}'),"
        " ('app/h.py::tool#tool','Tool','run_tool','{}'), ('input:env:KEY','RuntimeInput','KEY','{}'), ('app/other.py::f','Function','f','{}'),"
        " ('pkg:npm/react','Package','react','{\"attrs\":{\"lockfiles\":[\"docs/yarn.lock\"],\"dev\":false}}'), ('pkg:npm/openai','Package','openai','{}'), ('docs/site/page.ts::g','Function','g','{}');"
        "INSERT INTO edges VALUES ('app/h.py::handler','app/h.py::call#llm_call:x','invokes','{}'), ('app/h.py::handler','app/h.py::tool#tool','invokes','{}'),"
        " ('app/h.py::handler','input:env:KEY','reads_input','{}'), ('app/h.py::tool#tool','app/h.py::call#llm_call:x','delegates_to','{}'),"
        " ('app/other.py::f','pkg:npm/openai','invokes','{}'), ('docs/site/page.ts::g','pkg:npm/react','invokes','{}');"
    )
    con.commit()
    con.close()
    data = build_map(out / "graph.db", min_group=1)
    ids = {n["id"] for n in data["nodes"]}
    assert "pkg:npm/react" not in ids and "docs/site/page.ts::g" not in ids and data["totals"]["left_out"] == 2  # a docs-site package and docs-site code, in both views, by the report's own rule
    focus = {n["id"] for n in data["nodes"] if n["focus"]}
    assert focus == {"app/h.py::handler", "app/h.py::call#llm_call:x", "app/h.py::tool#tool", "input:env:KEY"}  # not the unrelated function or package


def test_the_node_detail_has_a_readable_title_the_code_and_what_feeds_and_follows_it(tmp_path: Path) -> None:
    from vibesecure.report.graph_map import node_detail

    out = make_scan(tmp_path)
    make_graph(out)
    repo = tmp_path / "repo"
    (repo / "app").mkdir(parents=True)
    (repo / "app" / "a.py").write_text("one\ntwo\nthree\n", encoding="utf-8")
    import sqlite3

    con = sqlite3.connect(out / "graph.db")
    evidence = '{"evidence":{"file":"app/a.py","start_line":2,"end_line":3,"extraction_method":"labelled library call"},"attrs":{"symbol":"openai.chat.create"}}'
    con.execute("UPDATE nodes SET data = ? WHERE id = 'app/a.py::call#llm_call:x'", (evidence,))
    con.execute("INSERT INTO edges VALUES ('app/a.py::<module>','app/a.py::call#llm_call:x','invokes','{}')")
    con.commit()
    con.close()
    detail = node_detail(out / "graph.db", "app/a.py::call#llm_call:x", repo)
    assert detail is not None
    assert detail["title"].startswith("Model call:") and detail["snippet"] == "two\nthree" and detail["file"] == "app/a.py"
    assert detail["findings"][0]["severity"] == "high" and [n["type"] for n in detail["fed_by"]] == ["Module"]
    assert node_detail(out / "graph.db", "no such node", repo) is None
    bare = node_detail(out / "graph.db", "app/a.py::call#llm_call:x", None)
    assert bare is not None and bare["snippet"] == ""  # no scanned folder, no code


def test_the_app_serves_the_map_the_d3_copy_and_marks_the_project_it_was_started_in(server: tuple[AppServer, str], tmp_path: Path) -> None:
    srv, rid = server
    cookie = {"Cookie": f"{COOKIE}=secret-token"}
    assert get(srv, f"/api/runs/{rid}/map", cookie)[0] == 404  # this scan has no graph.db
    out = Path(str(runs.find_run(rid, srv.cache_dir)["path"]))  # type: ignore[index]
    make_graph(out)
    status, body, _ = get(srv, f"/api/runs/{rid}/map", cookie)
    assert status == 200 and json.loads(body)["totals"]["nodes"] == 7
    assert get(srv, f"/api/runs/{rid}/map")[0] == 401  # no cookie, no map
    status, js, headers = get(srv, "/d3.bundle.js", cookie)
    assert status == 200 and b"forceSimulation" in js and headers["Content-Type"].startswith("text/javascript")
    assert get(srv, "/d3.bundle.js")[0] == 401 and get(srv, "/graph.js", cookie)[0] == 200
    listed = json.loads(get(srv, "/api/runs", cookie)[1])
    assert listed[0]["here"] is False  # the test scan's project is not the folder the tests run in
