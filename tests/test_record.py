"""The harness record: one structured description of each model call (no model)."""

from typing import Any, cast

from pydantic import JsonValue

from tests.helpers import edge, node
from tests.test_flows import STREAM, py, ts  # noqa: F401  (fixtures)
from vibesecure.graph.sqlite_store import SqliteGraphStore
from vibesecure.l1.harness.record import build_records
from vibesecure.l1.pipeline import L1Result
from vibesecure.schema.graph import Edge, EdgeType, Node, NodeType

CALL = "app.py::ask#llm_call:openai.create"
RUN = "app/agent/loop.py::run_agent#llm_call:BaseChatModel.astream"


def call_node(**attrs: JsonValue) -> Node:
    return node(CALL, NodeType.LLM_CALL).model_copy(update={"attrs": {"operation": "llm_call", **attrs}})


def with_attrs(e: Edge, **attrs: JsonValue) -> Edge:
    return e.model_copy(update={"attrs": attrs})


def prompt_edge(target: str, segment: str, content: str, role: str = "prompt", **extra: JsonValue) -> Edge:
    return with_attrs(edge(CALL, target, EdgeType.READS_FROM), role=role, segment=segment, content=content, **extra)


def flow_edge(source: str, segment: str, kind: str, trust: str) -> Edge:
    return with_attrs(edge(source, CALL, EdgeType.PASSES_UNTRUSTED_TO), sink_operation="llm_call", segment=segment, kind=kind, trust=trust)


def record(nodes: list[Node], edges: list[Edge]) -> dict[str, Any]:
    return build_records({n.id: n for n in nodes}, edges)[CALL]


def harness_of(n: Node) -> dict[str, Any]:
    return cast(dict[str, Any], n.attrs["harness"])


def segment(rec: dict[str, Any], name: str) -> dict[str, Any]:
    return next(s for s in rec["segments"] if s["segment"] == name)


# ------------------------------------------------------------------------------- built by hand


def test_trust_runs_from_attacker_down_to_repo_text() -> None:
    rec = record(
        [call_node()],
        [prompt_edge("app.py::<module>#prompt:1", "system", "text"), flow_edge("app.py::chat#source:q", "user", "request", "attacker"),
         flow_edge("app.py::agent#llm_call:x#source", "user", "model_output", "model")],  # fmt: skip
    )
    assert segment(rec, "system")["max_trust"] == "repo" and segment(rec, "user")["max_trust"] == "attacker"
    assert segment(rec, "user")["trusts"] == ["attacker", "model"]
    assert rec["tainted_segments"] == ["user"]  # repo text alone is not tainted


def test_fetched_content_with_no_traced_source_is_unknown_not_clean() -> None:
    rec = record([call_node()], [prompt_edge("app.py::load#db_read:x", "system", "context", role="context", operation="db_read")])
    assert segment(rec, "system")["sources"][0]["trust"] == "unknown" and rec["tainted_segments"] == ["system"]


def test_a_tool_result_counts_as_outside_text() -> None:
    rec = record([call_node()], [prompt_edge("app.py::t#tool", "tool_result", "tool_result", role="tool_result")])
    assert segment(rec, "tool_result")["max_trust"] == "external"


def test_the_context_edge_and_the_flow_edge_for_one_source_are_one_source() -> None:
    op = "app.py::load#db_read:x"
    rec = record([call_node()], [prompt_edge(op, "system", "context", role="context", operation="db_read"), flow_edge(f"{op}#source", "system", "stored_data", "attacker")])
    (source,) = segment(rec, "system")["sources"]
    assert source == {"from": op, "content": "context", "trust": "attacker", "operation": "db_read", "kind": "stored_data"}


def test_segments_come_in_a_fixed_order_and_empty_ones_are_absent() -> None:
    rec = record([call_node()], [flow_edge("a#source:x", "messages", "request", "attacker"), prompt_edge("p", "system", "text"), flow_edge("b#source:y", "user", "request", "attacker")])
    assert [s["segment"] for s in rec["segments"]] == ["system", "user", "messages"]


def test_tools_gates_and_the_loop_around_a_call() -> None:
    loop = node("app.py::ask#loop", NodeType.CONTROL_LOOP).model_copy(update={"attrs": {"bounded": True, "step_limit": "range(5)", "managed_by_library": False}})
    safe = node("t1#tool", NodeType.TOOL).model_copy(update={"attrs": {"privilege": "write", "needs_approval": True}})
    risky = node("t2#tool", NodeType.TOOL).model_copy(update={"attrs": {"privilege": "execute", "needs_approval": False}})
    gate = node("app.py::confirm#gate", NodeType.APPROVAL_GATE)
    rec = record(
        [call_node(), loop, safe, risky, gate],
        [edge("app.py::ask#loop", CALL, EdgeType.INVOKES), edge("app.py::ask#loop", "t1#tool", EdgeType.DELEGATES_TO), edge("app.py::ask#loop", "t2#tool", EdgeType.DELEGATES_TO),
         edge("app.py::confirm#gate", "t1#tool", EdgeType.APPROVES)],  # fmt: skip
    )
    assert rec["tools"] == [
        {"id": "t1#tool", "privilege": "write", "needs_approval": True, "defences": []},
        {"id": "t2#tool", "privilege": "execute", "needs_approval": False, "defences": []},
    ]
    assert rec["controls"] == {
        "loop": "app.py::ask#loop", "bounded": True, "step_limit": "range(5)", "managed_by_library": False,
        "approval_gates": ["app.py::confirm#gate"], "tools_without_approval": ["t2#tool"],
    }  # fmt: skip


def test_memory_that_is_read_into_the_call() -> None:
    read = node("memory:x/notes", NodeType.MEMORY).model_copy(update={"name": "notes", "attrs": {"read_into": [CALL], "written_by": ["app.py::save#db_write:x"]}})
    other = node("memory:x/other", NodeType.MEMORY).model_copy(update={"name": "other", "attrs": {"read_into": ["elsewhere"], "written_by": []}})
    rec = record([call_node(), read, other], [])
    assert rec["memory"] == [{"id": "memory:x/notes", "name": "notes", "written_by": ["app.py::save#db_write:x"], "keyed_by_identity": "unknown"}]
    keyed = build_records({n.id: n for n in [call_node(), read]}, [], {"memory:x/notes": "all"})
    assert keyed[CALL]["memory"][0]["keyed_by_identity"] == "all"


def test_where_the_answer_goes_and_which_function_makes_the_call() -> None:
    out = with_attrs(edge(f"{CALL}#source", "app.py::run#shell:run", EdgeType.PASSES_UNTRUSTED_TO), sink_operation="shell", kind="model_output", trust="model", path_len=4)
    rec = record([call_node()], [out])
    assert rec["output"] == {"in_function": "app.py::ask", "reaches": [{"to": "app.py::run#shell:run", "operation": "shell", "path_len": 4}]}


def test_settings_keep_plain_literals_and_leave_the_prompt_out() -> None:
    args: list[JsonValue] = [
        {"keyword": "temperature", "kind": "literal", "value_type": "number", "value": "0"},
        {"keyword": "model", "kind": "literal", "value_type": "string", "value": "gpt-4o"},
        {"keyword": "system", "kind": "literal", "value_type": "string", "value": "You are helpful"},
        {"keyword": "tools", "kind": "name"},
        {"position": 0, "kind": "literal", "value_type": "string", "value": "positional"},
    ]
    rec = record([call_node(arguments=args)], [])
    assert {k: v for k, v in rec["settings"].items() if k != "argument_names"} == {"literals": {"model": "gpt-4o", "temperature": "0"}, "model_is_literal": True}
    assert {"model", "temperature"} <= set(rec["settings"]["argument_names"])  # every keyword written at the call, for the "no limit set" checks
    assert {k: v for k, v in record([call_node()], [])["settings"].items() if k != "argument_names"} == {"literals": {}, "model_is_literal": False}


def test_only_model_calls_get_a_record_and_it_is_the_same_every_time() -> None:
    other = node("app.py::x#shell:run", NodeType.OPERATION).model_copy(update={"attrs": {"operation": "shell"}})
    nodes = {n.id: n for n in [call_node(), other]}
    edges = [flow_edge("a#source:x", "user", "request", "attacker"), prompt_edge("p", "system", "text")]
    first, second = build_records(nodes, edges), build_records(nodes, list(reversed(edges)))
    assert list(first) == [CALL] and first == second


# ------------------------------------------------------------------------------------- fixtures


def test_the_typescript_call_shows_stored_rows_in_the_system_segment_and_a_tool_nobody_approves(ts: tuple[L1Result, SqliteGraphStore]) -> None:  # noqa: F811
    l1, store = ts
    call = store.get_node(STREAM)
    assert call is not None
    h = harness_of(call)
    assert h["tainted_segments"] == ["system", "messages"]
    system = segment(h, "system")
    assert system["max_trust"] == "attacker" and {s["kind"] for s in system["sources"] if "kind" in s} == {"stored_data"}
    assert segment(h, "messages")["sources"][0]["kind"] == "request"
    assert [(t["privilege"], t["needs_approval"]) for t in h["tools"]] == [("write", False)]
    assert h["controls"]["bounded"] is True and h["controls"]["step_limit"] == "maxSteps: 5" and h["controls"]["managed_by_library"] is True
    assert h["controls"]["tools_without_approval"] == ["lib/tools.ts::tools.saveNote.execute#tool"]
    assert [m["name"] for m in h["memory"]] == ["notes"] and h["settings"] == {"literals": {"maxSteps": "5"}, "model_is_literal": False, "argument_names": ["maxSteps", "messages", "model", "system", "tools"]}
    assert l1.harness.counts["model_call_records"] == 1


def test_the_python_call_separates_system_text_the_request_and_tool_results(py: tuple[L1Result, SqliteGraphStore]) -> None:  # noqa: F811
    _, store = py
    call = store.get_node(RUN)
    assert call is not None
    h = harness_of(call)
    assert [s["segment"] for s in h["segments"]] == ["system", "user", "tool_result"]
    assert segment(h, "system")["max_trust"] == "repo" and segment(h, "user")["max_trust"] == "attacker"
    assert h["tainted_segments"] == ["user", "tool_result"]
    assert {t["id"].rsplit("::", 1)[-1]: t["needs_approval"] for t in h["tools"]} == {"delete_row#tool": True, "search#tool": False}
    assert h["controls"]["approval_gates"] and h["controls"]["tools_without_approval"] == ["app/agent/tools_impl.py::search#tool"]
    assert [m["name"] for m in h["memory"]] == ["messages"]


def test_existing_attributes_on_the_call_are_kept(ts: tuple[L1Result, SqliteGraphStore]) -> None:  # noqa: F811
    _, store = ts
    call = store.get_node(STREAM)
    assert call is not None and call.attrs["operation"] == "llm_call" and "arguments" in call.attrs and "harness" in call.attrs
