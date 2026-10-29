"""The call graph in the stored repo graph: routes reach tools, gates and model calls (no model)."""

from pathlib import Path

import pytest

from vibesecure.graph.sqlite_store import SqliteGraphStore
from vibesecure.graph.traversal import reachable_from, to_networkx
from vibesecure.l0.coverage import list_files
from vibesecure.l1.link import package_id
from vibesecure.l1.pipeline import ModelSetup, run_l1
from vibesecure.schema.evidence import Evidence, SyntaxSpan
from vibesecure.schema.finding import Finding, FixType, Layer, Severity, stable_finding_id
from vibesecure.schema.graph import EdgeType, NodeType

FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "agent-callgraph"
CHAT = "app/api.py::endpoint:POST /chat"


def _finding(file: str, line: int) -> Finding:
    ev = Evidence(file=file, start_line=line, end_line=line, span=SyntaxSpan(node_type="x", start_byte=0, end_byte=1), extraction_method="t")
    return Finding(
        id=stable_finding_id("t.check", file, ["t"]), check_id="t.check", layer=Layer.L0, severity=Severity.MEDIUM,
        confidence=0.8, title="t", message="t", source_tool="opengrep", evidence=ev, node_ids=["t"], fix_type=FixType.GUIDANCE,
    )  # fmt: skip


@pytest.fixture(scope="module")
def store(tmp_path_factory: pytest.TempPathFactory) -> SqliteGraphStore:
    from vibesecure.l0.scan import L0Result
    from vibesecure.l0.coverage import build_coverage

    files = list_files(FIXTURE)
    tools = (FIXTURE / "app" / "agent" / "tools.py").read_text(encoding="utf-8").splitlines()
    line = 1 + next(i for i, l in enumerate(tools) if "return await spec.run(args)" in l)
    l0 = L0Result(findings=[_finding("app/agent/tools.py", line)], runs=[], coverage=build_coverage(files, []))
    s = SqliteGraphStore()
    run_l1(FIXTURE, files, s, None, l0=l0, models=ModelSetup(None, None, "m", "n", "no key"), fetch=None,
           work_dir=tmp_path_factory.mktemp("work"))  # fmt: skip
    return s


def test_routes_are_found_without_a_model_and_marked_unconfirmed(store: SqliteGraphStore) -> None:
    ep = store.get_node(CHAT)
    assert ep is not None and ep.type == NodeType.ENDPOINT
    assert ep.attrs["framework_classified"] is False and ep.confidence < 1
    handler = store.get_node("app/api.py::chat")
    assert handler is not None and handler.type == NodeType.HANDLER  # the call graph's node, now a handler
    lines = (FIXTURE / "app" / "api.py").read_text(encoding="utf-8").splitlines()
    assert handler.evidence.start_line == 1 + next(i for i, l in enumerate(lines) if l.startswith("async def chat("))  # the definition, not the route


def test_call_edges_say_how_they_were_found(store: SqliteGraphStore) -> None:
    edges = {(e.source, e.target): e for e in store.edges(EdgeType.INVOKES)}
    gate = edges[("app/agent/loop.py::handle_call", "app/agent/tools_impl.py::confirm_first")]
    assert gate.attrs["call_kinds"] == ["field"] and gate.attrs["resolved_by"] == ["flow"]
    typed = edges[("app/api.py::chat", "app/service.py::begin_turn")]
    assert typed.attrs["resolved_by"] == ["types"] and typed.confidence == 0.95
    tools = store.get_node("app/agent/tools.py::ToolSpec")
    assert tools is not None and tools.type == NodeType.CLASS


def test_package_calls_carry_the_symbol(store: SqliteGraphStore) -> None:
    edges = {(e.source, e.target): e for e in store.edges(EdgeType.INVOKES)}
    llm = edges[("app/agent/loop.py::run_agent", package_id("pypi", "langchain-core"))]
    assert "langchain_core.language_models.BaseChatModel.bind_tools" in llm.attrs["symbols"]  # type: ignore[operator]


def test_the_chat_route_reaches_the_gate_the_tool_and_the_model_call(store: SqliteGraphStore) -> None:
    reached = reachable_from(to_networkx(store), [CHAT], [EdgeType.INVOKES])
    assert "app/agent/tools_impl.py::confirm_first" in reached  # approval gate, through spec.gate
    assert "app/agent/tools_impl.py::delete_row" in reached  # tool, through spec.run
    assert "app/agent/loop.py::run_agent" in reached  # through the generate= callback
    assert package_id("pypi", "langchain-core") in reached  # the model call


def test_the_health_route_reaches_nothing(store: SqliteGraphStore) -> None:
    reached = reachable_from(to_networkx(store), ["app/api.py::endpoint:GET /health"], [EdgeType.INVOKES])
    assert reached == {"app/api.py::health"}


def test_findings_attach_to_the_innermost_function(store: SqliteGraphStore) -> None:
    assert store.findings_for_node("app/agent/tools.py::run_tool")


def test_functions_carry_control_flow_counts(store: SqliteGraphStore) -> None:
    functions = [n for n in store.nodes(NodeType.FUNCTION) if n.evidence.file.endswith(".py")]
    with_facts = [n for n in functions if "control_flow" in n.attrs]
    assert functions and len(with_facts) >= len(functions) * 0.9  # lambdas and over-large bodies may have none
    facts = with_facts[0].attrs["control_flow"]
    assert isinstance(facts, dict) and {"branches", "loops", "early_exits", "raises", "handlers"} <= set(facts)


def test_functions_carry_how_they_behave_when_they_fail(store: SqliteGraphStore) -> None:
    functions = [n for n in store.nodes(NodeType.FUNCTION) if n.evidence.file.endswith(".py") and "failure_behaviour" in n.attrs]
    assert functions
    behaviours = [n.attrs["failure_behaviour"] for n in functions]
    seen = {str(b["behaviour"]) for b in behaviours if isinstance(b, dict)}
    assert seen <= {"raises", "returns_false", "mixed", "returns_nothing", "none_seen"} and len(seen) >= 2
    sample = functions[0].attrs["failure_behaviour"]
    assert isinstance(sample, dict) and {"raises", "returns", "handlers", "swallowing_handlers"} <= set(sample)
