"""The defences inventory: proven on the path, proven by control flow, or only nearby (no model)."""

from pathlib import Path
from typing import Any, cast

import pytest

from tests.helpers import edge
from tests.test_flows import py, ts  # noqa: F401  (fixtures)
from tests.test_tools import graph, tool
from vibesecure.graph.sqlite_store import SqliteGraphStore
from vibesecure.l1.harness.defences import build_defences
from vibesecure.l1.harness.inputs import ParamInputs
from vibesecure.l1.harness.tools import enrich_tools
from vibesecure.l1.operations import OperationGraph
from vibesecure.l1.pipeline import L1Result
from vibesecure.l1.resolve import CodeGraph
from vibesecure.schema.evidence import Evidence, ResolvedBy, SyntaxSpan
from vibesecure.schema.graph import Edge, EdgeType, Node, NodeType

APP = '''\
def ask(x, user):
    clean = escape(x)
    if not is_valid(clean):
        raise ValueError("bad")
    check_user(user)
    log_it(x)
    reply = client.chat(clean)
    verify_after(reply)
    return reply


def late(x):
    reply = client.chat(x)
    is_valid(x)
    return reply


def lenient(x):
    if not is_valid(x):
        log_it("bad")
    return client.chat(x)


def ignored(x):
    is_valid(x)
    return client.chat(x)


def entry(x, user):
    limit_user(user)
    return ask(x, user)
'''


class Built:
    def __init__(self, cg: CodeGraph) -> None:
        self.cg, self.nodes, self.edges = cg, [], []  # type: ignore[var-annotated]
        self.src = APP.encode()

    def add(self, function: str, operation: str, call: str, **attrs: Any) -> str:
        start = self.src.index(call.encode(), self.src.index(f"def {function}(".encode()))
        op_id = f"app.py::{function}#{operation}:{call.split('(')[0]}"
        ev = Evidence(file="app.py", start_line=1, end_line=1, span=SyntaxSpan(node_type="call", start_byte=start, end_byte=start + len(call)), extraction_method="test")
        node_type = NodeType.LLM_CALL if operation == "llm_call" else NodeType.OPERATION
        self.nodes.append(Node(id=op_id, type=node_type, name=call, evidence=ev, confidence=1.0, resolved_by=ResolvedBy.STATIC, attrs={"operation": operation, **attrs}))
        self.edges.append(edge(f"app.py::{function}", op_id, EdgeType.INVOKES).model_copy(update={"attrs": {"operation": operation}}))
        return op_id

    def inventory(self, extra: list[Edge] | None = None) -> dict[str, dict[str, Any]]:
        ops = OperationGraph(nodes=self.nodes, edges=self.edges)
        return build_defences(self.cg, ops, [*self.edges, *(extra or [])])


@pytest.fixture(scope="module")
def built(tmp_path_factory: pytest.TempPathFactory) -> tuple[Built, dict[str, str], dict[str, dict[str, Any]]]:
    cg = graph(tmp_path_factory.mktemp("def"), {"app.py": APP})
    b = Built(cg)
    ids = {
        "chat": b.add("ask", "llm_call", "client.chat(clean)"),
        "escape": b.add("ask", "sanitise", "escape(x)", neutralises=["sql"], failure="returns_nothing"),
        "valid": b.add("ask", "validate", "is_valid(clean)", failure="returns_false"),
        "user": b.add("ask", "authorize", "check_user(user)", failure="raises"),
        "after": b.add("ask", "validate", "verify_after(reply)", failure="raises"),
        "late_chat": b.add("late", "llm_call", "client.chat(x)"),
        "late_valid": b.add("late", "validate", "is_valid(x)", failure="returns_false"),
        "len_chat": b.add("lenient", "llm_call", "client.chat(x)"),
        "len_valid": b.add("lenient", "validate", "is_valid(x)", failure="returns_false"),
        "ign_chat": b.add("ignored", "llm_call", "client.chat(x)"),
        "ign_valid": b.add("ignored", "validate", "is_valid(x)", failure="returns_false"),
        "limit": b.add("entry", "rate_limit", "limit_user(user)", failure="raises"),
    }
    path_edge = edge("app.py::entry#source:x", ids["chat"], EdgeType.PASSES_UNTRUSTED_TO).model_copy(update={"attrs": {
        "sink_operation": "llm_call", "segment": "user", "kind": "request", "trust": "attacker",
        "path": [{"file": "app.py", "start_byte": 0, "end_byte": 5, "kind": "parameter"}, {"file": "app.py", "start_byte": b.nodes[1].evidence.span.start_byte, "end_byte": b.nodes[1].evidence.span.end_byte, "kind": "call"}, {"file": "app.py", "kind": "sink call", "start_byte": 0, "end_byte": 1}],  # type: ignore[union-attr]
    }})
    return b, ids, b.inventory([path_edge])


def names(entries: list[dict[str, Any]]) -> list[str]:
    return [e["id"].split("#")[1] for e in entries]


def test_a_defence_the_data_passes_through_is_on_the_path(built: tuple[Built, dict[str, str], dict[str, dict[str, Any]]]) -> None:
    _, ids, inv = built
    (found,) = inv[ids["chat"]]["on_path"]
    assert found["operation"] == "sanitise" and found["neutralises"] == ["sql"] and found["segment"] == "user" and found["source"] == "app.py::entry#source:x"


def test_a_defence_that_every_path_goes_through_is_a_gate(built: tuple[Built, dict[str, str], dict[str, dict[str, Any]]]) -> None:
    _, ids, inv = built
    assert names(inv[ids["chat"]]["gates"]) == ["authorize:check_user", "validate:is_valid"]  # a returned false with a raise on the failing branch, and a call that raises


def test_a_defence_that_comes_after_the_call_is_nearby_and_says_why(built: tuple[Built, dict[str, str], dict[str, dict[str, Any]]]) -> None:
    _, ids, inv = built
    after = next(n for n in inv[ids["chat"]]["nearby"] if n["id"].endswith("verify_after"))
    assert after["where"] == "same function" and after["status"] == "bypass_skipped"
    late = inv[ids["late_chat"]]
    # Its result is not looked at either, which the query reports first; coming after the call is the second problem.
    assert late["gates"] == [] and late["nearby"][0]["status"] == "result_ignored"


def test_a_defence_whose_failure_lets_the_call_run_is_not_a_gate(built: tuple[Built, dict[str, str], dict[str, dict[str, Any]]]) -> None:
    _, ids, inv = built
    lenient = inv[ids["len_chat"]]
    assert lenient["gates"] == [] and lenient["nearby"][0]["status"] == "bypass_failure_continues"


def test_a_defence_whose_result_is_ignored_is_not_a_gate(built: tuple[Built, dict[str, str], dict[str, dict[str, Any]]]) -> None:
    _, ids, inv = built
    assert inv[ids["ign_chat"]]["gates"] == [] and inv[ids["ign_chat"]]["nearby"][0]["status"] == "result_ignored"


def test_a_defence_in_a_calling_function_is_nearby_not_proven(built: tuple[Built, dict[str, str], dict[str, dict[str, Any]]]) -> None:
    _, ids, inv = built
    caller = next(n for n in inv[ids["chat"]]["nearby"] if n["id"].endswith("limit_user"))
    assert caller["where"] == "caller app.py::entry" and caller["status"] == "other_function"


def test_none_found_lists_the_kinds_that_are_neither_on_the_path_nor_a_gate(built: tuple[Built, dict[str, str], dict[str, dict[str, Any]]]) -> None:
    _, ids, inv = built
    assert inv[ids["chat"]]["none_found"] == ["rate_limit", "auth_check"]  # the rate limit is in a caller: nearby, not proven
    assert inv[ids["late_chat"]]["none_found"] == ["validate", "sanitise", "authorize", "rate_limit", "auth_check"]


def test_only_model_calls_get_an_inventory_and_it_is_the_same_every_time(built: tuple[Built, dict[str, str], dict[str, dict[str, Any]]]) -> None:
    b, ids, inv = built
    assert set(inv) == {ids["chat"], ids["late_chat"], ids["len_chat"], ids["ign_chat"]}
    assert b.inventory() == b.inventory()


def test_a_tool_lists_the_defence_kinds_its_code_can_reach(tmp_path: Path) -> None:
    cg = graph(tmp_path, {"app.py": APP})
    b = Built(cg)
    valid = b.add("ask", "validate", "is_valid(clean)", failure="returns_false")
    write = b.add("entry", "db_write", "limit_user(user)")
    ops = OperationGraph(nodes=b.nodes, edges=b.edges)
    (out,) = enrich_tools(cg, [tool("app.py::entry")], ops, [], ParamInputs())
    assert out.attrs["defences"] == ["validate"] and out.attrs["privilege"] == "write" and valid and write  # entry reaches ask


def test_the_scan_stores_the_inventory_on_the_record(ts: tuple[L1Result, SqliteGraphStore], py: tuple[L1Result, SqliteGraphStore]) -> None:  # noqa: F811
    for _, store in (ts, py):
        calls = [n for n in store.nodes() if "harness" in n.attrs]
        assert calls
        for call in calls:
            defences = cast(dict[str, Any], cast(dict[str, Any], call.attrs["harness"])["defences"])
            assert set(defences) == {"on_path", "gates", "nearby", "none_found"}
            assert defences["none_found"] == ["validate", "sanitise", "authorize", "rate_limit", "auth_check"]  # the fixtures have no labelled defences
