"""Untrusted data: Source nodes and the paths they take to risky calls (recorded model answers only)."""

import shutil
from pathlib import Path

import pytest

from tests.test_harness import judge
from tests.test_harness import scan as scan_py
from tests.test_harness_js import FIXTURE, scan
from pydantic import JsonValue

from vibesecure.graph.sqlite_store import SqliteGraphStore
from vibesecure.l1.harness.flows import config
from vibesecure.l1.pipeline import L1Result
from vibesecure.schema.graph import EdgeType, NodeType

INSERT = "lib/notes.ts::saveNote#db_write:from.insert"
STREAM = "app/api/chat/route.ts::POST#llm_call:ai.streamText"


@pytest.fixture(scope="module")
def ts(tmp_path_factory: pytest.TempPathFactory) -> tuple[L1Result, SqliteGraphStore]:
    l1, store, _ = scan(FIXTURE, tmp_path_factory.mktemp("w"))
    return l1, store


@pytest.fixture(scope="module")
def py(tmp_path_factory: pytest.TempPathFactory) -> tuple[L1Result, SqliteGraphStore]:
    l1, store, _ = scan_py(tmp_path_factory.mktemp("w"), judge())
    return l1, store


def flows(store: SqliteGraphStore) -> dict[tuple[str, str], dict[str, JsonValue]]:
    return {(e.source, e.target): e.attrs for e in store.edges(EdgeType.PASSES_UNTRUSTED_TO) if "sink_operation" in e.attrs}


def test_a_form_field_reaches_the_database_write(ts: tuple[L1Result, SqliteGraphStore]) -> None:
    _, store = ts
    source = store.get_node("app/actions.ts::addNote#source:formData")
    assert source is not None and source.type == NodeType.SOURCE
    assert source.attrs["kind"] == "request" and source.attrs["trust"] == "attacker" and source.attrs["parameter"] == "formData"
    assert source.attrs["route"] == "app/actions.ts::endpoint:POST action:addNote" and source.attrs["side"] == "server"
    assert flows(store)[(source.id, INSERT)]["sink_operation"] == "db_write"
    producer = {(e.source, e.target) for e in store.edges(EdgeType.PASSES_UNTRUSTED_TO) if e.attrs.get("role") == "input"}
    assert ("app/actions.ts::addNote", source.id) in producer  # the handler is where it enters


def test_the_request_body_reaches_the_model_call(ts: tuple[L1Result, SqliteGraphStore]) -> None:
    _, store = ts
    assert flows(store)[("app/api/chat/route.ts::POST#source:req", STREAM)]["sink_operation"] == "llm_call"


def test_a_model_chosen_tool_argument_reaches_the_write(ts: tuple[L1Result, SqliteGraphStore]) -> None:
    _, store = ts
    source = "lib/tools.ts::tools.saveNote.execute#source:text"
    node = store.get_node(source)
    assert node is not None and node.attrs["kind"] == "tool_input" and node.attrs["trust"] == "model"
    assert flows(store)[(source, INSERT)]["trust"] == "model"
    assert ("lib/tools.ts::tools.saveNote.execute#tool", source) in {(e.source, e.target) for e in store.edges(EdgeType.PASSES_UNTRUSTED_TO)}


def test_reads_are_not_sinks_and_nothing_else_is_invented(ts: tuple[L1Result, SqliteGraphStore]) -> None:
    _, store = ts
    assert not any("listNotes" in target for _, target in flows(store))  # `userId` from the body goes to a read
    assert len(flows(store)) == 3
    assert not any(source == "app/actions.ts::addNote#source:formData" and "streamText" in target for source, target in flows(store))


def test_python_handlers_dependencies_are_not_sources(py: tuple[L1Result, SqliteGraphStore]) -> None:
    _, store = py
    sources = {n.id for n in store.nodes(NodeType.SOURCE)}
    assert "app/api.py::chat#source:message" in sources  # the user's message
    assert not any(s.endswith(("#source:user", "#source:db", "#source:indexer", "#source:agent")) for s in sources)  # Depends(...) values
    assert flows(store)[("app/api.py::chat#source:message", "app/agent/loop.py::run_agent#llm_call:BaseChatModel.astream")]["kind"] == "request"


def test_model_output_written_to_the_database_is_a_flow(py: tuple[L1Result, SqliteGraphStore]) -> None:
    _, store = py
    model_output = "app/agent/loop.py::run_agent#llm_call:BaseChatModel.astream#source"
    node = store.get_node(model_output)
    assert node is not None and node.attrs["kind"] == "model_output" and node.attrs["trust"] == "model"
    assert (model_output, "app/history.py::save_message#db_write:Connection.execute") in flows(store)


def test_the_summary_counts_flows_by_kind(ts: tuple[L1Result, SqliteGraphStore]) -> None:
    l1, _ = ts
    c = l1.harness.counts
    assert c["sources"] == 3 and c["flows"] == 3 and c["flows_request"] == 2 and c["flows_tool_input"] == 1


def test_ids_do_not_change_when_lines_are_added_above(tmp_path: Path) -> None:
    copy = tmp_path / "repo"
    shutil.copytree(FIXTURE, copy)
    for rel in ("app/actions.ts", "lib/notes.ts"):
        f = copy / rel
        f.write_text("// a comment\n\n\n" + f.read_text(encoding="utf-8"), encoding="utf-8")
    _, before, _ = scan(FIXTURE, tmp_path / "a")
    _, after, _ = scan(copy, tmp_path / "b")
    assert {n.id for n in before.nodes(NodeType.SOURCE)} == {n.id for n in after.nodes(NodeType.SOURCE)}
    assert set(flows(before)) == set(flows(after))


def test_the_configuration_skips_response_parameters() -> None:
    cfg = config()
    assert {"res", "response", "reply", "next"} <= set(cfg["handler_params_skipped"])
    assert "db_write" in cfg["sink_operations"] and "db_read" not in cfg["sink_operations"]
