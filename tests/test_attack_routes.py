"""The AI-route classification (docs/decisions.md, 2026-11-25): run on demand and reused while the code is unchanged,
every answer checked by code, the AI routes named in the red team's task, and Results listing AI routes never tested."""

from __future__ import annotations

import json
import shutil
import sys
from pathlib import Path
from typing import Any

import pytest

from vibesecure.attack import prompts, routes
from vibesecure.attack.graph import attack_graph_data
from vibesecure.attack.ledger import Ledger
from vibesecure.cli.main import scan
from vibesecure.l2.verify import Repo as QuoteRepo
from vibesecure.schema.attack import ActionKind, AttackMode, AttackRun, AttackScope, RouteKind, RouteMap

from tests.test_ship_run import _no_network

FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "nextjs-supabase-ai"
CHAT: dict[str, Any] = {"method": "POST", "path": "/api/chat", "kind": "agent", "reason": "streams a model answer and can call saveNote", "streams": True,
        "quotes": [{"file": "app/api/chat/route.ts", "quote": "const result = streamText({"}],
        "fields": [{"name": "messages", "quotes": [{"file": "app/api/chat/route.ts", "quote": "const { messages, userId } = await req.json();"}]}]}  # fmt: skip

AGENT = r'''
import json, sys, pathlib
task = sys.stdin.read()
assert task.startswith(ROUTES)
ctx = json.loads(pathlib.Path("context.json").read_text())
assert [r["path"] for r in ctx["routes"]] == ["/api/chat"]
pathlib.Path("answers.json").write_text(json.dumps({"routes": [ANSWER]}))
print(json.dumps({"type": "result", "result": "done", "total_cost_usd": 0.03, "num_turns": 2, "usage": {"output_tokens": 7}}))
'''


@pytest.fixture
def scanned(tmp_path: Path) -> Path:
    repo = tmp_path / "app"
    shutil.copytree(FIXTURE, repo)
    out = tmp_path / "out"
    scan(repo, out, cache_dir=tmp_path / "cache", fetch=_no_network, draw_map=False, review=False)
    return out


def _agent(tmp_path: Path) -> tuple[str, ...]:
    script = tmp_path / "routes_agent.py"
    script.write_text(f"ROUTES = {prompts.ROUTES!r}\nANSWER = {CHAT!r}\n" + AGENT, encoding="utf-8")
    return (str(script),)


def test_check_keeps_only_listed_routes_with_quotes_code_finds() -> None:
    repo = QuoteRepo(FIXTURE, [], None)
    listed = [{"method": "POST", "path": "/api/chat", "file": "app/api/chat/route.ts"},
              {"method": "GET", "path": "/notes", "file": "app/notes/page.tsx"},
              {"method": "GET", "path": "/health", "file": "app/health.ts"}]  # fmt: skip
    answers = {"routes": [
        {**CHAT, "method": "ANY", "fields": [*CHAT["fields"], {"name": "system", "quotes": [{"file": "app/api/chat/route.ts", "quote": "messages,"}]}]},
        {"method": "GET", "path": "/notes", "kind": "chat", "quotes": []},
        {"method": "GET", "path": "/invented", "kind": "not_ai"},
        {"method": "POST", "path": "/api/chat", "kind": "not_ai"},
        {"method": "GET", "path": "/notes", "kind": "spaceship"}]}  # fmt: skip
    rmap = routes.check(answers, listed, repo)
    [chat] = rmap.routes
    assert chat.kind is RouteKind.AGENT and chat.streams and chat.method == "POST"  # the method was written differently
    assert [f.name for f in chat.fields] == ["messages"]  # "system"'s quote does not name it
    assert sorted(rmap.unclassified) == ["GET /health", "GET /notes"]  # never assumed not to be AI
    reasons = [d["reason"] for d in rmap.dropped]
    assert "a field's quote must name the field" in reasons and "an AI route needs a quote of the code that shows it" in reasons
    assert "not a route the scan listed, or answered twice" in reasons and "not a valid answer or an unknown kind" in reasons
    assert routes.check({"routes": [{"method": "GET", "path": "/health", "kind": "not_ai"}]}, listed, repo).routes[0].kind is RouteKind.NOT_AI


def test_it_runs_on_demand_is_reused_and_runs_again_when_the_code_changes(scanned: Path, tmp_path: Path) -> None:
    args = _agent(tmp_path)
    first = routes.ensure(scanned, exe=sys.executable, args=args, use_agent=True)
    assert first is not None and [r.path for r in first.ai()] == ["/api/chat"] and first.agent == "done" and first.cost_usd == 0.03
    calls: list[str] = []
    again = routes.ensure(scanned, exe=sys.executable, args=("-c", "raise SystemExit(1)"), use_agent=True, say=calls.append)
    assert again == first and calls == []  # reused: no new run
    (tmp_path / "app" / "lib" / "format.ts").write_text("export const x = 1;\n", encoding="utf-8")
    assert routes.current(scanned) is None  # the code changed
    third = routes.ensure(scanned, exe=sys.executable, args=args, use_agent=True)
    assert third is not None and third.ai()[0].fields[0].name == "messages"
    assert routes.ensure(tmp_path / "not-a-scan", use_agent=True) is None


def test_without_claude_code_there_is_no_classification(scanned: Path) -> None:
    assert routes.ensure(scanned, use_agent=False) is None


def test_a_red_team_run_gets_the_ai_routes_in_its_task(scanned: Path, tmp_path: Path) -> None:
    attack = tmp_path / "attack"
    led = Ledger.create(attack, target_url="http://127.0.0.1:3000", scope=AttackScope.REPO, mode=AttackMode.MANUAL)
    lines = routes.for_attack(scanned, attack, exe=sys.executable, args=_agent(tmp_path), use_agent=True)
    assert lines == ["POST /api/chat (app/api/chat/route.ts): agent, streams; fields that reach a prompt: messages"]
    task = prompts.orchestrator_prompt(led.run, map_available=False, ai_routes=lines)
    assert "AI routes, from the code" in task and "  - POST /api/chat (app/api/chat/route.ts): agent" in task
    assert "No AI-route classification is available" in prompts.orchestrator_prompt(led.run, map_available=False)
    assert routes.for_run(attack) is not None and routes.for_attack(None, attack) is None


def test_route_patterns_match_concrete_paths() -> None:
    for route, path, ok in (("/api/notes/[id]", "/api/notes/42", True), ("/api/notes/:id", "/api/notes/42/", True),
                            ("/api/notes/{id}", "/api/notes", False), ("/api/chat", "/api/chat", True), ("/api/chat", "/api/chats", False)):  # fmt: skip
        assert bool(routes.pattern(route).match(path)) is ok, (route, path)


def test_results_list_the_ai_routes_no_step_was_sent_to(tmp_path: Path) -> None:
    led = Ledger.create(tmp_path, target_url="http://127.0.0.1:3000", scope=AttackScope.REPO, mode=AttackMode.AUTO)
    rmap = RouteMap.model_validate({"routes": [
        {"method": "POST", "path": "/api/chat", "file": "a.ts", "kind": "agent", "fields": [{"name": "messages", "quotes": []}]},
        {"method": "POST", "path": "/api/notes/[id]", "file": "b.ts", "kind": "ingestion"},
        {"method": "GET", "path": "/health", "file": "c.ts", "kind": "not_ai"}], "unclassified": ["GET /x"]})  # fmt: skip
    (tmp_path / routes.ATTACK_FILE).write_text(rmap.model_dump_json(), encoding="utf-8")
    led.add(ActionKind.REQUEST, "probe", "POST http://127.0.0.1:3000/api/notes/7", target="http://127.0.0.1:3000/api/notes/7")
    data = attack_graph_data(led.run, tmp_path)
    assert data["ai_routes"] == {"total": 2, "unclassified": 1, "untested": [
        {"method": "POST", "path": "/api/chat", "kind": "agent", "file": "a.ts", "fields": ["messages"]}]}
    assert attack_graph_data(AttackRun(id="x", target_url="http://x", scope=AttackScope.REPO, mode=AttackMode.AUTO))["ai_routes"] is None


def test_routes_past_the_cap_are_listed_as_unclassified(scanned: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    raw = json.loads((scanned / ".cache" / "scan.json").read_text(encoding="utf-8"))
    raw["routes"] = [*raw["routes"], {"file": "app/x.ts", "method": "GET", "path": "/extra", "line": 1}]
    (scanned / ".cache" / "scan.json").write_text(json.dumps(raw), encoding="utf-8")
    monkeypatch.setattr(routes, "MAX_ROUTES", 1)  # only /api/chat goes to the agent (the stand-in checks that)
    rmap = routes.ensure(scanned, exe=sys.executable, args=_agent(tmp_path), use_agent=True)
    assert rmap is not None and rmap.unclassified == ["GET /extra"] and "more than 1 routes" in rmap.dropped[-1]["reason"]
