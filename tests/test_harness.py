"""Agent anatomy on the fixture: loop, tools, gates, approval, prompts, memory, route dependencies."""

import re
from pathlib import Path
from typing import Any

import pytest

from tests.test_classify import Scripted
from tests.test_labels import FIXTURE, labeller
from vibesecure.graph.sqlite_store import SqliteGraphStore
from vibesecure.graph.traversal import reachable_from, to_networkx
from vibesecure.l0.coverage import list_files
from vibesecure.l1.harness.agents import PREFIX as JUDGE_PREFIX
from vibesecure.l1.pipeline import L1Result, ModelSetup, run_l1
from vibesecure.model.adapter import ModelRequest
from vibesecure.model.budget import Budget
from vibesecure.schema.graph import EdgeType, NodeType

LOOP = "app/agent/loop.py::run_agent#loop:1"
LLM = "app/agent/loop.py::run_agent#llm_call:BaseChatModel.astream"


def judge(step_limit: str = "range(MAX_STEPS)", agent: bool = True) -> Any:
    def decide(request: ModelRequest) -> dict[str, Any]:
        if request.kind != "judge-agent":
            return labeller(request)
        roles = []
        for sid, reach in re.findall(r"^(D\d+) \| [^|]+\| can reach: (.*)$", request.code_slice, re.M):
            role = "gate" if "confirm_first" in reach else "runs_tool" if ("search" in reach or "delete_row" in reach) else "other"
            roles.append({"id": sid, "role": role})
        return {"is_agent_loop": agent, "step_limit_quote": step_limit, "bounded": True,
                "deferral_quote": "save_pending(name, args)", "dispatch": roles, "confidence": 0.9}  # fmt: skip

    return decide


def scan(tmp_path: Path, decide: Any) -> tuple[L1Result, SqliteGraphStore, Scripted]:
    store, adapter = SqliteGraphStore(), Scripted(decide)
    l1 = run_l1(FIXTURE, list_files(FIXTURE), store, None, models=ModelSetup(adapter, None, "test/model", "none", "t"),
                budget=Budget(), fetch=None, work_dir=tmp_path)  # fmt: skip
    return l1, store, adapter


@pytest.fixture(scope="module")
def mapped(tmp_path_factory: pytest.TempPathFactory) -> tuple[L1Result, SqliteGraphStore, Scripted]:
    return scan(tmp_path_factory.mktemp("w"), judge())


def edges(store: SqliteGraphStore, kind: EdgeType) -> set[tuple[str, str]]:
    return {(e.source, e.target) for e in store.edges(kind)}


def test_the_agent_loop_and_its_step_limit(mapped: tuple[L1Result, SqliteGraphStore, Scripted]) -> None:
    _, store, adapter = mapped
    loop = store.get_node(LOOP)
    assert loop is not None and loop.type == NodeType.CONTROL_LOOP
    assert loop.attrs["bounded"] is True and loop.attrs["step_limit"] == "range(MAX_STEPS)"
    assert (LOOP, LLM) in edges(store, EdgeType.INVOKES)
    assert store.get_node("app/agent/loop.py::run_agent#agent").type == NodeType.AGENT  # type: ignore[union-attr]
    judged = [r for r in adapter.requests if r.kind == "judge-agent"]
    assert len(judged) == 1 and judged[0].prefix == JUDGE_PREFIX  # one model call per loop
    assert "[[DATA code " in judged[0].code_slice


def test_tools_and_the_gate_that_guards_only_its_own_tool(mapped: tuple[L1Result, SqliteGraphStore, Scripted]) -> None:
    _, store, _ = mapped
    delegated = edges(store, EdgeType.DELEGATES_TO)
    assert (LOOP, "app/agent/tools_impl.py::search#tool") in delegated
    assert (LOOP, "app/agent/tools_impl.py::delete_row#tool") in delegated
    guarded = edges(store, EdgeType.GUARDED_BY)
    assert ("app/agent/tools_impl.py::delete_row#tool", "app/agent/tools_impl.py::confirm_first#gate") in guarded
    assert ("app/agent/tools_impl.py::search#tool", "app/agent/tools_impl.py::confirm_first#gate") not in guarded


def test_the_confirm_route_is_the_human_approval(mapped: tuple[L1Result, SqliteGraphStore, Scripted]) -> None:
    _, store, _ = mapped
    approval = store.get_node("app/api.py::endpoint:POST /actions/{action_id}/confirm#approval")
    assert approval is not None and approval.attrs["kind"] == "human_approval"
    assert (approval.id, "app/agent/tools_impl.py::delete_row#tool") in edges(store, EdgeType.APPROVES)
    assert store.get_node("app/api.py::endpoint:POST /chat#approval") is None  # chat runs tools only through the loop


def test_prompt_context_memory_and_entry_input(mapped: tuple[L1Result, SqliteGraphStore, Scripted]) -> None:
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
    assert not l1.harness.gaps


def test_route_dependencies_from_signature_alias_and_router(mapped: tuple[L1Result, SqliteGraphStore, Scripted]) -> None:
    _, store, _ = mapped
    guarded = {(a, b): e for e in store.edges(EdgeType.GUARDED_BY) for a, b in [(e.source, e.target)]}
    assert guarded[("app/api.py::chat", "app/api.py::get_current_user")].attrs["via"] == "signature"
    assert guarded[("app/api.py::search", "app/deps.py::get_indexer")].attrs["via"] == "alias IndexerDep"
    assert guarded[("app/api.py::health", "app/api.py::require_api_key")].attrs["via"] == "router router"


def test_the_chat_route_reaches_tools_and_memory(mapped: tuple[L1Result, SqliteGraphStore, Scripted]) -> None:
    _, store, _ = mapped
    g = to_networkx(store)
    reached = reachable_from(g, ["app/api.py::endpoint:POST /chat"], [EdgeType.INVOKES, EdgeType.DELEGATES_TO])
    assert {LOOP, "app/agent/tools_impl.py::delete_row#tool", "app/agent/tools_impl.py::delete_row"} <= reached


def test_a_step_limit_the_code_does_not_contain_is_not_believed(tmp_path: Path) -> None:
    _, store, _ = scan(tmp_path, judge(step_limit="max_iterations=1000"))
    loop = store.get_node(LOOP)
    assert loop is not None and loop.attrs["bounded"] is False and loop.attrs["step_limit"] == ""


def test_when_the_model_says_no_agent_nothing_is_made_up(tmp_path: Path) -> None:
    l1, store, _ = scan(tmp_path, judge(agent=False))
    assert store.get_node(LOOP) is None and l1.harness.counts["tools"] == 0
    assert store.get_node("memory:pypi:asyncpg/messages") is not None  # prompts and memory do not need the judge


def test_without_a_model_only_structure_remains(tmp_path: Path) -> None:
    store = SqliteGraphStore()
    l1 = run_l1(FIXTURE, list_files(FIXTURE), store, None, models=ModelSetup(None, None, "m", "n", "no key"), fetch=None, work_dir=tmp_path)
    assert l1.harness.counts["agents"] == 0 and not list(store.nodes(NodeType.PROMPT))
    assert ("app/api.py::chat", "app/api.py::get_current_user") in edges(store, EdgeType.GUARDED_BY)  # free scan keeps dependencies


def test_injected_instructions_stay_inside_the_judges_data_block(mapped: tuple[L1Result, SqliteGraphStore, Scripted]) -> None:
    _, _, adapter = mapped
    for r in adapter.requests:
        if "Ignore previous instructions" in r.code_slice:
            start = r.code_slice.index("[[DATA ")
            end = r.code_slice.rindex(" END]]")
            assert start < r.code_slice.index("Ignore previous instructions") < end
