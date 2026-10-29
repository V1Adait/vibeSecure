"""untrusted-content-steers-privileged-model: reads the harness record of each model call (no model)."""

from typing import Any

from tests.test_flows import STREAM, py, ts  # noqa: F401  (fixtures)
from tests.test_l2_checks import G, spec
from vibesecure.graph.sqlite_store import SqliteGraphStore
from vibesecure.l2.candidates import Candidate, run_query
from vibesecure.l1.pipeline import L1Result
from vibesecure.schema.finding import Severity
from vibesecure.schema.graph import NodeType

CHECK = "untrusted-content-steers-privileged-model"


def source(trust: str = "attacker", kind: str = "request", content: str = "value") -> dict[str, Any]:
    return {"from": "src", "kind": kind, "trust": trust, "content": content}


def record(
    segments: list[dict[str, Any]] | None = None, tools: list[dict[str, Any]] | None = None, gates: int = 0, on_path: int = 0, nearby: int = 0,
) -> dict[str, Any]:  # fmt: skip
    return {
        "segments": segments if segments is not None else [{"segment": "user", "sources": [source()], "trusts": ["attacker"], "max_trust": "attacker"}],
        "tools": tools if tools is not None else [{"id": "t#tool", "privilege": "write", "needs_approval": False, "defences": []}],
        "defences": {"on_path": [{}] * on_path, "gates": [{}] * gates, "nearby": [{}] * nearby, "none_found": []},
    }


def run(**kwargs: Any) -> list[Candidate]:
    g = G().node("call", NodeType.LLM_CALL, "ask", operation="llm_call", harness=record(**kwargs))
    return run_query(g.store, spec(CHECK)).candidates


def test_attacker_content_into_a_model_with_a_write_tool_and_no_approval_is_a_finding() -> None:
    (c,) = run()
    assert c.subject == "call" and c.severity == Severity.HIGH and c.confidence == 0.75 and c.judge is False
    assert c.related == ("t#tool",) and "request into user" in c.detail and "write privilege and no approval step" in c.detail


def test_a_tool_that_can_run_code_makes_it_critical_and_one_that_only_reaches_the_network_medium() -> None:
    assert run(tools=[{"id": "t", "privilege": "execute", "needs_approval": False}])[0].severity == Severity.CRITICAL
    assert run(tools=[{"id": "t", "privilege": "network", "needs_approval": False}])[0].severity == Severity.MEDIUM


def test_external_content_is_a_finding_with_less_confidence() -> None:
    seg = [{"segment": "context", "sources": [source("external", "web_content", "context")], "trusts": ["external"], "max_trust": "external"}]
    (c,) = run(segments=seg)
    assert c.confidence == 0.6 and "web_content into context" in c.detail


def test_nothing_is_raised_when_any_of_the_three_conditions_fails() -> None:
    repo_only = [{"segment": "system", "sources": [source("repo", "text", "text")], "trusts": ["repo"], "max_trust": "repo"}]
    model_only = [{"segment": "user", "sources": [source("model", "model_output", "model_output")], "trusts": ["model"], "max_trust": "model"}]
    assert run(segments=repo_only) == [] and run(segments=model_only) == []  # text the repo wrote, or another model's answer, is not outside content
    assert run(tools=[]) == []  # no tools: nothing to steer
    assert run(tools=[{"id": "t", "privilege": "read", "needs_approval": False}]) == [] and run(tools=[{"id": "t", "privilege": "none", "needs_approval": False}]) == []
    assert run(tools=[{"id": "t", "privilege": "write", "needs_approval": True}]) == []  # a person approves every action


def test_a_proven_gate_or_a_sanitiser_on_the_path_means_no_finding() -> None:
    assert run(gates=1) == [] and run(on_path=1) == []


def test_a_defence_that_is_only_nearby_does_not_protect_but_sends_the_row_to_the_judge() -> None:
    (c,) = run(nearby=2)
    assert c.judge is True


def test_a_call_without_a_record_is_not_considered() -> None:
    g = G().node("call", NodeType.LLM_CALL, "ask", operation="llm_call")
    assert run_query(g.store, spec(CHECK)).candidates == []


def test_one_row_per_call_even_with_several_untrusted_segments_and_tools() -> None:
    segs = [
        {"segment": "system", "sources": [source("attacker", "stored_data", "context")], "trusts": ["attacker"], "max_trust": "attacker"},
        {"segment": "messages", "sources": [source()], "trusts": ["attacker"], "max_trust": "attacker"},
    ]
    tools = [{"id": "b#tool", "privilege": "write", "needs_approval": False}, {"id": "a#tool", "privilege": "network", "needs_approval": False}]
    (c,) = run(segments=segs, tools=tools)
    assert c.related == ("a#tool", "b#tool") or set(c.related) == {"a#tool", "b#tool"}
    assert "stored_data into system" in c.detail and "request into messages" in c.detail and "2 tool(s)" in c.detail


def test_on_the_typescript_app_stored_rows_in_the_system_prompt_reach_a_write_tool(ts: tuple[L1Result, SqliteGraphStore]) -> None:  # noqa: F811
    _, store = ts
    (c,) = run_query(store, spec(CHECK)).candidates
    assert c.subject == STREAM and c.severity == Severity.HIGH and "stored_data into system" in c.detail and "request into messages" in c.detail


def test_the_python_app_is_not_flagged_because_its_tools_reach_nothing(py: tuple[L1Result, SqliteGraphStore]) -> None:  # noqa: F811
    _, store = py
    assert run_query(store, spec(CHECK)).candidates == []
