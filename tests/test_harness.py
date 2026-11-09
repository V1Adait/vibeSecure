"""Agent anatomy on the fixture: loop, tools, gates, approval, prompts, memory, route dependencies.

The coding agent's answers come from tests/agent.py: library labels by symbol, and `agent` items judged by what each
call site can reach. The scan checks every answer as it would a user's agent's."""

from pathlib import Path

import pytest

from tests.agent import FIXTURE, FIXTURE_LABELS, judge_agents, label_from, scan_with_agent
from vibesecure.graph.sqlite_store import SqliteGraphStore
from vibesecure.graph.traversal import reachable_from, to_networkx
from vibesecure.l0.coverage import list_files
from vibesecure.l1.pending import PendingItem
from vibesecure.l1.pipeline import L1Result, run_l1
from vibesecure.l1.review import CODE_WARNING, next_items, write_pending
from vibesecure.schema.graph import EdgeType, NodeType

LOOP = "app/agent/loop.py::run_agent#loop:1"
LLM = "app/agent/loop.py::run_agent#llm_call:BaseChatModel.astream"
Mapped = tuple[L1Result, SqliteGraphStore, list[PendingItem]]


def scan(tmp_path: Path, **judge: object) -> Mapped:
    l1, store, _, asked = scan_with_agent(FIXTURE, tmp_path, judge_agents(label_from(FIXTURE_LABELS), **judge))  # type: ignore[arg-type]
    return l1, store, asked


@pytest.fixture(scope="module")
def mapped(tmp_path_factory: pytest.TempPathFactory) -> Mapped:
    return scan(tmp_path_factory.mktemp("w"))


def edges(store: SqliteGraphStore, kind: EdgeType) -> set[tuple[str, str]]:
    return {(e.source, e.target) for e in store.edges(kind)}


def test_the_agent_loop_and_its_step_limit(mapped: Mapped) -> None:
    _, store, asked = mapped
    loop = store.get_node(LOOP)
    assert loop is not None and loop.type == NodeType.CONTROL_LOOP
    assert loop.attrs["bounded"] is True and loop.attrs["step_limit"] == "range(MAX_STEPS)"
    assert (LOOP, LLM) in edges(store, EdgeType.INVOKES)
    agent = store.get_node("app/agent/loop.py::run_agent#agent")
    assert agent is not None and agent.type == NodeType.AGENT and agent.attrs["judged_by"] == "agent"
    judged = [i for i in asked if i.kind == "agent" and i.subject == LOOP]
    assert len(judged) == 1  # one question per loop
    assert "D1 |" in judged[0].detail and judged[0].end_line > judged[0].line  # the call sites and the loop's own lines


def test_tools_and_the_gate_that_guards_only_its_own_tool(mapped: Mapped) -> None:
    _, store, _ = mapped
    delegated = edges(store, EdgeType.DELEGATES_TO)
    assert (LOOP, "app/agent/tools_impl.py::search#tool") in delegated
    assert (LOOP, "app/agent/tools_impl.py::delete_row#tool") in delegated
    guarded = edges(store, EdgeType.GUARDED_BY)
    assert ("app/agent/tools_impl.py::delete_row#tool", "app/agent/tools_impl.py::confirm_first#gate") in guarded
    assert ("app/agent/tools_impl.py::search#tool", "app/agent/tools_impl.py::confirm_first#gate") not in guarded


def test_the_confirm_route_is_the_human_approval(mapped: Mapped) -> None:
    _, store, _ = mapped
    approval = store.get_node("app/api.py::endpoint:POST /actions/{action_id}/confirm#approval")
    assert approval is not None and approval.attrs["kind"] == "human_approval"
    assert (approval.id, "app/agent/tools_impl.py::delete_row#tool") in edges(store, EdgeType.APPROVES)
    assert store.get_node("app/api.py::endpoint:POST /chat#approval") is None  # chat runs tools only through the loop


def test_prompt_context_memory_and_entry_input(mapped: Mapped) -> None:
    l1, store, _ = mapped
    reads = edges(store, EdgeType.READS_FROM)
    prompt = store.get_node("app/context.py::<module>#prompt:1")
    assert prompt is not None and "research assistant" in prompt.attrs["excerpt"]  # type: ignore[operator]
    assert (LLM, prompt.id) in reads
    assert (LLM, "app/history.py::load_history#db_read:Connection.fetch") in reads  # history is context
    memory = store.get_node("memory:pypi:asyncpg/messages")
    assert memory is not None and memory.attrs["owasp_asi"] == ["ASI06"]
    assert ("app/history.py::save_message#db_write:Connection.execute", memory.id) in edges(store, EdgeType.PERSISTS_TO)
    assert (LLM, memory.id) in reads
    llm = store.get_node(LLM)
    assert llm is not None and llm.attrs["entry_inputs"] == ["app/api.py::chat:message"]  # the user's message
    # Since reads are sinks (coverage decision 1), the one gap is real: load's parameters reach a query and nothing calls it.
    assert [g.subject for g in l1.harness.gaps] == ["app/db.py::load"]


def test_route_dependencies_from_signature_alias_and_router(mapped: Mapped) -> None:
    _, store, _ = mapped
    guarded = {(a, b): e for e in store.edges(EdgeType.GUARDED_BY) for a, b in [(e.source, e.target)]}
    assert guarded[("app/api.py::chat", "app/api.py::get_current_user")].attrs["via"] == "signature"
    assert guarded[("app/api.py::search", "app/deps.py::get_indexer")].attrs["via"] == "alias IndexerDep"
    assert guarded[("app/api.py::health", "app/api.py::require_api_key")].attrs["via"] == "router router"


def test_the_chat_route_reaches_tools_and_memory(mapped: Mapped) -> None:
    _, store, _ = mapped
    g = to_networkx(store)
    reached = reachable_from(g, ["app/api.py::endpoint:POST /chat"], [EdgeType.INVOKES, EdgeType.DELEGATES_TO])
    assert {LOOP, "app/agent/tools_impl.py::delete_row#tool", "app/agent/tools_impl.py::delete_row"} <= reached


def test_a_step_limit_the_code_does_not_contain_is_not_believed(tmp_path: Path) -> None:
    _, store, _ = scan(tmp_path, step_limit="max_iterations=1000")
    loop = store.get_node(LOOP)
    assert loop is not None and loop.attrs["bounded"] is False and loop.attrs["step_limit"] == ""


def test_when_the_agent_says_no_agent_nothing_is_made_up(tmp_path: Path) -> None:
    l1, store, _ = scan(tmp_path, agent=False)
    assert store.get_node(LOOP) is None and l1.harness.counts["tools"] == 0
    assert store.get_node("memory:pypi:asyncpg/messages") is not None  # prompts and memory do not need the judgement


def test_with_no_answers_only_structure_remains_and_the_questions_are_listed(tmp_path: Path) -> None:
    store = SqliteGraphStore()
    l1 = run_l1(FIXTURE, list_files(FIXTURE), store, None, fetch=None, work_dir=tmp_path)
    assert l1.harness.counts["agents"] == 0 and not list(store.nodes(NodeType.PROMPT))
    assert ("app/api.py::chat", "app/api.py::get_current_user") in edges(store, EdgeType.GUARDED_BY)  # free scan keeps dependencies
    assert {"label_call", "classify_package"} <= {i.kind for i in l1.pending}  # what the agent is asked first


def test_an_item_carrying_injected_instructions_reaches_the_agent_with_the_warning(mapped: Mapped, tmp_path: Path) -> None:
    """The fixture's store.py says "Ignore previous instructions". Whatever an item shows from the repo is handed to the
    agent as untrusted data with the warning, and the scan's own result does not depend on that text."""
    l1, store, _ = mapped
    out = tmp_path / "out"
    out.mkdir()
    write_pending(out, store, FIXTURE, [*l1.pending, PendingItem("role", "role:app/store.py::x", "app/store.py::x", "test", "app/store.py", 1, 40)], None)
    items = next_items(out, limit=50)
    assert items and all(i["warning"] == CODE_WARNING for i in items)
    assert any("Ignore previous instructions" in i["code"] for i in items)
