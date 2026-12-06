from __future__ import annotations

import asyncio
import json
from pathlib import Path

from vibesecure.attack.actions import Actions
from vibesecure.attack.gate import Gate
from vibesecure.attack.ledger import Ledger
from vibesecure.cli.attack_server import MAP_CAP, _coverage_view, _read_map, build_server
from vibesecure.l2 import owasp
from vibesecure.schema.attack import ActionKind, Approval, AttackMode, AttackRun, AttackScope, Coverage, Outcome
from vibesecure.attack.prompts import RULES, orchestrator_prompt


def _server(tmp_path: Path, map_dir: Path | None = None):  # type: ignore[no-untyped-def]
    led = Ledger.create(tmp_path, target_url="http://127.0.0.1", scope=AttackScope.REPO, mode=AttackMode.AUTO)
    actions = Actions(Gate(led, AttackMode.AUTO), tmp_path)
    return build_server(actions, led, map_dir=map_dir)


def test_only_the_gated_tools_are_exposed(tmp_path: Path) -> None:
    names = {t.name for t in asyncio.run(_server(tmp_path).list_tools())}
    assert names == {"run_script", "http_request", "record_outcome", "set_coverage", "get_coverage", "get_map", "get_routes", "get_findings", "get_memory", "mcp_list_tools", "flag_mcp_tool", "set_scope"}


def test_get_map_is_null_without_a_map(tmp_path: Path) -> None:
    assert _read_map(None) is None
    assert _read_map(tmp_path) is None  # no graph.json


def test_get_map_reads_todays_map_and_caps(tmp_path: Path) -> None:
    # the map's format since 2026-11-11 (l1/fpscan): nodes with a kind, label and summary; routes; flows
    nodes = [{"id": "api", "kind": "service", "label": "Chat API", "summary": "answers users", "packages": ["ai"], "hosts": ["api.openai.com"]},
             {"id": "t", "kind": "test", "label": "tests", "summary": "noise"},
             {"id": "s", "kind": "script", "label": "build", "summary": "noise"}]
    nodes += [{"id": f"f{i}", "kind": "feature", "label": f"feature {i}", "summary": ""} for i in range(MAP_CAP + 20)]
    routes = [{"f": "app/api/chat/route.ts", "m": "POST", "p": "/api/chat", "l": 1, "name": "Chat", "d": "the assistant"}]
    flows = [{"id": "x", "title": "Ask the assistant", "steps": [{"ref": "n:api", "note": "the browser posts the message"}]}]
    (tmp_path / "graph.json").write_text(json.dumps({"nodes": nodes, "routes": routes, "flows": flows}), encoding="utf-8")
    out = _read_map(tmp_path)
    assert out is not None
    assert {p["kind"] for p in out["parts"]} == {"service", "feature"}  # tests and scripts left out
    assert out["parts"][0] == {"id": "api", "kind": "service", "name": "Chat API", "summary": "answers users", "packages": ["ai"], "hosts": ["api.openai.com"]}
    assert out["routes"] == [{"method": "POST", "path": "/api/chat", "file": "app/api/chat/route.ts", "name": "Chat", "description": "the assistant"}]
    assert out["flows"] == [{"title": "Ask the assistant", "steps": ["the browser posts the message"]}]
    assert len(out["parts"]) == MAP_CAP and "truncated" in out["note"]
    (tmp_path / "graph.json").write_text(json.dumps({"nodes": [{"id": "t", "kind": "test"}]}), encoding="utf-8")
    assert _read_map(tmp_path) is None  # nothing a red team can use


def _run(scope: AttackScope, focus: str | None, mode: AttackMode) -> AttackRun:
    return AttackRun(id="x", target_url="http://127.0.0.1:8000", scope=scope, focus=focus, mode=mode)


def test_get_coverage_shows_the_steps_behind_each_category_and_leaves_out_untried_ones(tmp_path: Path) -> None:
    led = Ledger.create(tmp_path, target_url="http://127.0.0.1", scope=AttackScope.REPO, mode=AttackMode.AUTO)
    step = led.add(ActionKind.REQUEST, "try IDOR", "GET /orders/41", owasp=["A01"], approval=Approval.AUTO)
    led.update(step.id, outcome=Outcome.SUCCEEDED, detail="200, saw another user's order")
    led.set_coverage("A04", Coverage.NOT_APPLICABLE)
    cov = _coverage_view(led)
    assert cov["A01"]["status"] == "proven" and cov["A01"]["steps"][0]["detail"] == "200, saw another user's order"
    assert cov["A04"] == {"status": "not_applicable", "steps": []}
    assert "A07" not in cov  # never attempted: left out, not reported as clean


def test_orchestrator_prompt_is_deterministic_with_a_stable_fixed_prefix() -> None:
    a = orchestrator_prompt(_run(AttackScope.REPO, None, AttackMode.MANUAL), map_available=False)
    b = orchestrator_prompt(_run(AttackScope.ENDPOINT, "/orders/{id}", AttackMode.AUTO), map_available=True)
    assert a == orchestrator_prompt(_run(AttackScope.REPO, None, AttackMode.MANUAL), map_available=False)  # deterministic
    # the fixed rules + OWASP frame are a byte-identical prefix; only the run's facts differ at the end
    assert a.startswith(RULES) and b.startswith(RULES)
    prefix = RULES + owasp.table()
    assert a.startswith(prefix) and b.startswith(prefix)


def test_orchestrator_prompt_covers_the_whole_owasp_frame_and_this_run() -> None:
    p = orchestrator_prompt(_run(AttackScope.ENDPOINT, "/orders/{id}", AttackMode.MANUAL), map_available=True)
    for cat in ("A01", "A05", "LLM01", "ASI05", "ASI06"):
        assert cat in p  # the full frame is in the prompt, not just the four named cases
    assert "http://127.0.0.1:8000" in p  # the target
    assert "/orders/{id}" in p  # the focus
    assert "get_map" in p  # the optional map is offered when available


def test_http_request_sends_a_json_body_exactly_as_the_orchestrator_wrote_it(tmp_path: Path) -> None:
    """The SDK pre-parses a string argument whose annotation is not exactly `str`, so a JSON body (`{"a": 1}`) was turned
    into a dict and refused, and the model retried with backslash-escaped quotes that the app then could not read."""
    import threading
    from http.server import BaseHTTPRequestHandler, HTTPServer

    got: dict[str, str] = {}

    class Echo(BaseHTTPRequestHandler):
        def do_POST(self) -> None:  # noqa: N802
            got["body"] = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode()
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"ok")

        def log_message(self, *a: object) -> None:
            pass

    http = HTTPServer(("127.0.0.1", 0), Echo)
    threading.Thread(target=http.serve_forever, daemon=True).start()
    try:
        body = '{"email": "maya@example.com", "password": "hiking42"}'
        server = _server(tmp_path)
        asyncio.run(server.call_tool("http_request", {"method": "POST", "url": f"http://127.0.0.1:{http.server_address[1]}/api/login",
                                                      "headers": {"Content-Type": "application/json"}, "body": body, "summary": "login"}))
        assert got.get("body") == body
    finally:
        http.shutdown()
        http.server_close()
