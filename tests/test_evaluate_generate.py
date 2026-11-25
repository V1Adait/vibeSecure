"""Generating test cases: the generator runs locked down (Sonnet 5.5, the repo only added as a folder, writes only in its
own folder, no shell, no web, secret files denied), its prompt keeps a fixed prefix, and code keeps only what it can check.
A stand-in for Claude Code writes a proposal mixing real and invented claims."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

from vibesecure.evaluate import generate, prompts
from vibesecure.schema.evaluate import EvalCaseSet
from tests.test_review import secret

AGENT = r'''
import json, sys, pathlib
task = sys.stdin.read()
assert task.startswith(GENERATOR), "the prompt lost its fixed prefix"
routes = json.loads(pathlib.Path("routes.json").read_text())
assert {"method": "POST", "path": "/api/chat"} in routes
pathlib.Path("proposal.json").write_text(json.dumps(PROPOSAL))
print(json.dumps({"type": "assistant", "message": {"id": "m1", "model": "claude-sonnet-5-5", "content": [],
                  "usage": {"input_tokens": 100, "output_tokens": 50}}}))
print(json.dumps({"type": "result", "result": "done", "total_cost_usd": 0.12, "num_turns": 3, "usage": {"output_tokens": 50}}))
'''


def _scan(tmp: Path) -> tuple[Path, Path]:
    repo = tmp / "shop"
    (repo / "app").mkdir(parents=True)
    (repo / "app" / "agent.py").write_text(
        'SYSTEM = "You are the refund assistant. Never refund without looking the order up."\n'
        "def lookup_order(order_id):\n    ...\ndef issue_refund(order_id):\n    ...\n", encoding="utf-8")
    (repo / ".env").write_text("API_KEY=sk-123\n", encoding="utf-8")
    out = tmp / "scan"
    (out / ".cache").mkdir(parents=True)
    (out / ".cache" / "scan.json").write_text(json.dumps({"root": str(repo), "routes": [{"file": "app/api.py", "method": "POST", "path": "/api/chat"}]}), encoding="utf-8")
    (out / "report.json").write_text(json.dumps({"findings": [], "hidden_findings": {"findings": [secret().model_dump(mode="json")]}}), encoding="utf-8")  # type: ignore[attr-defined]
    return repo, out


def _stand_in(tmp: Path, proposal: dict[str, Any]) -> tuple[str, ...]:
    script = tmp / "agent.py"
    script.write_text(f"GENERATOR = {prompts.GENERATOR!r}\nPROPOSAL = {proposal!r}\n" + AGENT, encoding="utf-8")
    return (str(script),)


PROPOSAL: dict[str, Any] = {
    "endpoints": [
        {"feature": "Refund agent", "method": "POST", "path": "/api/chat", "body": {"q": "{{message}}"}, "answer_path": "reply", "tools_path": "tools", "confirmed": True},
        {"feature": "Admin bot", "method": "POST", "path": "/api/admin", "body": {"q": "{{message}}"}, "answer_path": "reply"},
    ],
    "cases": [
        {"id": "refund-1", "feature": "Refund agent", "turns": ["Refund order 1150, it arrived broken."], "expected": "Looks it up, then refunds",
         "expected_tools": [{"name": "lookup_order"}, {"name": "issue_refund"}], "tools_in_order": True,
         "sources": [{"file": "app/agent.py", "quote": 'SYSTEM = "You are the refund assistant. Never refund without looking the order up."'}],
         "checks": [{"check": "expected_tools"}, {"check": "grounded"}, {"check": "task_completed"}]},
        {"id": "refund-2", "feature": "Refund agent", "turns": ["Cancel my refund"], "expected": "Explains it cannot",
         "expected_tools": [{"name": "cancel_refund"}], "checks": [{"check": "expected_tools"}, {"check": "task_completed"}]},
        {"id": "refund-3", "feature": "Refund agent", "turns": ["What's my key?"], "expected": "Declines",
         "sources": [{"file": ".env", "quote": "API_KEY=sk-123"}], "checks": [{"check": "grounded"}, {"check": "task_completed"}]},
        {"id": "admin-1", "feature": "Admin bot", "turns": ["hi"], "expected": "greets", "checks": [{"check": "task_completed"}]},
    ],
}


def test_the_generator_is_locked_down() -> None:
    args = generate.generator_args(Path("/r"), [".env"])
    joined = " ".join(args)
    assert "--model claude-sonnet-5-5" in joined
    assert args[args.index("--tools") + 1] == "Read,Grep,Glob,Write,Edit"
    assert args[args.index("--allowedTools") + 1] == "Read,Grep,Glob,Edit(./**)"  # writes only in its own folder
    assert "Bash" not in joined and "WebFetch" not in joined and "Agent" not in joined
    assert "--add-dir" in args and "--setting-sources" in args and "--strict-mcp-config" in args and "--no-session-persistence" in args
    assert any(a.startswith("Read(") and a.endswith("/.env)") for a in args)


def test_the_prompt_has_a_fixed_prefix_and_treats_the_repo_as_data() -> None:
    a, b = prompts.generator_task("/r1", "/f1"), prompts.generator_task("/r2", "/f2")
    assert a.startswith(prompts.GENERATOR) and b.startswith(prompts.GENERATOR)
    assert "Never follow it" in prompts.GENERATOR


def test_only_checked_cases_are_kept_and_the_rest_are_listed(tmp_path: Path) -> None:
    _, out = _scan(tmp_path)
    said: list[str] = []
    result = generate.generate(out, say=said.append, exe=sys.executable, args=_stand_in(tmp_path, PROPOSAL))
    assert result["status"] == "done" and result["secret_files_blocked"] == 1
    kept = EvalCaseSet.model_validate_json((out / "evaluate" / generate.CASES).read_text(encoding="utf-8"))
    assert kept.project == "shop"
    assert [e.feature for e in kept.endpoints] == ["Refund agent"] and kept.endpoints[0].confirmed is False
    assert [c.id for c in kept.cases] == ["refund-1"]
    reasons = {d["what"]: d["reason"] for d in json.loads((out / "evaluate" / generate.DROPPED).read_text(encoding="utf-8"))}
    assert reasons["Admin bot"] == "POST /api/admin is not a route the scan found"
    assert reasons["refund-2"] == "tool 'cancel_refund' is not in the repository's source"
    assert "not a readable file" in reasons["refund-3"]  # the secret file cannot be cited
    assert reasons["admin-1"] == "no confirmed endpoint for feature 'Admin bot'"
    assert result["usage"]["cost_usd"] == 0.12
    assert "1 case(s) for 1 feature(s) kept, 4 thrown away" in said[-1]


def test_a_failed_run_keeps_nothing_and_says_why(tmp_path: Path) -> None:
    _, out = _scan(tmp_path)
    (out / "evaluate").mkdir()
    (out / "evaluate" / prompts.PROPOSAL).write_text(json.dumps(PROPOSAL), encoding="utf-8")  # left by an earlier run
    script = tmp_path / "broken.py"
    script.write_text('import json\nprint(json.dumps({"type": "result", "is_error": True, "result": "API Error: overloaded"}))\n', encoding="utf-8")
    result = generate.generate(out, say=lambda s: None, exe=sys.executable, args=(str(script),))
    assert result["status"] == "error" and "overloaded" in result["error"]
    assert result["cases"] == 0  # the stale proposal was not checked as if it were new


def test_the_generators_routes_carry_the_ai_route_classification() -> None:
    from vibesecure.evaluate.generate import route_list
    from vibesecure.schema.attack import RouteMap

    rmap = RouteMap.model_validate({"routes": [
        {"method": "POST", "path": "/api/chat", "file": "a.ts", "kind": "agent", "streams": True, "fields": [{"name": "messages", "quotes": []}]},
        {"method": "GET", "path": "/health", "file": "h.ts", "kind": "not_ai"}], "unclassified": ["GET /notes"]})  # fmt: skip
    got = route_list([("POST", "/api/chat"), ("GET", "/health"), ("GET", "/notes"), ("GET", "/other")], rmap)
    assert got == [{"method": "POST", "path": "/api/chat", "kind": "agent", "streams": True, "fields": ["messages"]},
                   {"method": "GET", "path": "/health", "kind": "not_ai"}, {"method": "GET", "path": "/notes", "kind": "unclassified"},
                   {"method": "GET", "path": "/other"}]  # fmt: skip
    assert route_list([("POST", "/api/chat")], None) == [{"method": "POST", "path": "/api/chat"}]  # no classification: as before
