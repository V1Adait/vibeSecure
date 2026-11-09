"""Untrusted data: Source nodes and the paths they take to risky calls (the coding agent's answers from tests/agent.py)."""

import shutil
from pathlib import Path

import pytest

from typing import Any

from tests.agent import Decide, scan_with_agent
from tests.test_harness import scan as scan_py
from tests.test_harness_js import FIXTURE, decide, scan
from pydantic import JsonValue

from vibesecure.graph.sqlite_store import SqliteGraphStore
from vibesecure.l0.coverage import list_files
from vibesecure.l1.harness.flows import config
from vibesecure.l1.pending import PendingItem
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
    l1, store, _ = scan_py(tmp_path_factory.mktemp("w"))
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
    assert len(flows(store)) == 4  # three direct flows and the stored one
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
    assert c["sources"] == 4 and c["flows"] == 4 and c["flows_request"] == 2 and c["flows_tool_input"] == 1 and c["flows_stored_data"] == 1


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
    # Reads are sinks too since 2026-11-09 (coverage decision 1: a file read or SQL query built from input is dangerous).
    assert {"db_write", "db_read", "file_read"} <= set(cfg["sink_operations"])


# ------------------------------------------------------------------------- stored data, callbacks, gaps


def test_stored_data_written_from_a_request_and_read_into_a_prompt(ts: tuple[L1Result, SqliteGraphStore]) -> None:
    _, store = ts
    source = store.get_node("lib/notes.ts::listNotes#db_read:from.select#source")
    assert source is not None and source.attrs["kind"] == "stored_data" and source.attrs["store"] == "notes"
    assert source.attrs["trust"] == "attacker" and source.attrs["written_by"] == [INSERT] and source.confidence == 0.6
    assert flows(store)[(source.id, STREAM)]["kind"] == "stored_data"  # the second-order injection path
    writer = {(e.source, e.target): e.attrs for e in store.edges(EdgeType.PASSES_UNTRUSTED_TO) if e.attrs.get("role") == "stored"}
    assert writer[(INSERT, source.id)]["store"] == "notes"
    assert store.get_node("app/notes/page.tsx::NotesPage#db_read:from.select#source") is None  # a read that reaches no sink is not kept


WORKER = """import { Worker } from "bullmq";
import { db } from "./db";

async function handle(job: { data: string }) {
  await db.from("jobs").insert({ payload: job.data });
}
new Worker("q", handle);

export async function orphan(text: string) {
  await db.from("misc").insert({ text });
}

export async function copy() {
  const rows = await db.from("shared").select("*");
  await db.from("archive").insert({ rows });
}
"""


def queue_answers(root: Path) -> Decide:
    """The fixture agent, plus: a bullmq `Worker` consumes a queue, and bullmq is a message queue."""
    base = decide(root)

    def answer(item: PendingItem) -> dict[str, Any] | None:
        if item.kind == "label_call" and item.subject.startswith("npm:bullmq ") and item.subject.endswith("Worker"):
            return {"operation": "queue", "returns_external_data": False, "data_arguments": [], "confidence": 0.9}
        if item.kind == "classify_package" and item.subject == "npm:bullmq":
            from tests.agent import site_line

            quote = site_line(root, item)[:20]
            return {"summary": "x", "capabilities": [{"tag": "message_queue", "proposed_tag": "", "why": "x", "quote": quote}] if len(quote) >= 4 else [], "confidence": 0.9}
        return base(item)

    return answer


DB = """import { createClient } from "@supabase/supabase-js";
export const db = createClient("http://x", "k");
"""
UI = """"use client";
import { db } from "./db";
export function Add() {
  db.from("shared").insert({ note: "hi" });
  return null;
}
"""


@pytest.fixture(scope="module")
def worker(tmp_path_factory: pytest.TempPathFactory) -> tuple[L1Result, SqliteGraphStore]:
    root = tmp_path_factory.mktemp("repo")
    (root / "package.json").write_text('{"dependencies": {"bullmq": "5.0.0", "@supabase/supabase-js": "2.45.0", "react": "19.0.0"}}', encoding="utf-8")
    (root / "db.ts").write_text(DB, encoding="utf-8")
    (root / "worker.ts").write_text(WORKER, encoding="utf-8")
    (root / "ui.tsx").write_text(UI, encoding="utf-8")
    l1, store, _, _ = scan_with_agent(root, tmp_path_factory.mktemp("w"), queue_answers(root))
    return l1, store


def test_a_function_handed_to_a_queue_consumer_takes_message_input(worker: tuple[L1Result, SqliteGraphStore]) -> None:
    _, store = worker
    source = store.get_node("worker.ts::handle#source:job")
    assert source is not None and source.attrs["kind"] == "queue_message" and source.attrs["trust"] == "external"
    assert [t for s, t in flows(store) if s == source.id] == ["worker.ts::handle#db_write:from.insert"]


def test_an_uncalled_function_that_is_no_known_entry_is_a_gap(worker: tuple[L1Result, SqliteGraphStore]) -> None:
    l1, store = worker
    assert any(g.startswith("untrusted flow: worker.ts::orphan") and "no known entry point" in g for g in l1.harness.gaps)
    assert store.get_node("worker.ts::orphan#source:text") is None  # not guessed to be a source
    assert not any("handle" in g for g in l1.harness.gaps)  # the registered consumer is not a gap


def test_a_browser_side_write_is_attacker_triggered_and_taints_the_store(worker: tuple[L1Result, SqliteGraphStore]) -> None:
    _, store = worker
    browser = [n for n in store.nodes(NodeType.SOURCE) if n.attrs["kind"] == "browser_client"]
    assert len(browser) == 1 and browser[0].attrs["trust"] == "attacker" and browser[0].id.startswith("ui.tsx::Add#db_write")
    stored = store.get_node("worker.ts::copy#db_read:from.select#source")
    assert stored is not None and stored.attrs["store"] == "shared" and stored.attrs["trust"] == "attacker"
    assert any(s == stored.id and "archive" not in t and t.startswith("worker.ts::copy#db_write") for s, t in flows(store))


def test_a_trace_cut_by_a_limit_is_reported(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import vibesecure.l1.harness.content as content

    monkeypatch.setattr(content, "MAX_VISITS", 2)
    l1, _, _ = scan(FIXTURE, tmp_path)
    assert any("traced only part of the way" in g for g in l1.harness.gaps)


def test_python_history_written_from_model_output_is_stored_data_in_the_next_prompt(py: tuple[L1Result, SqliteGraphStore]) -> None:
    _, store = py
    source = store.get_node("app/history.py::load_history#db_read:Connection.fetch#source")
    assert source is not None and source.attrs["kind"] == "stored_data" and source.attrs["store"] == "messages" and source.attrs["trust"] == "model"
    assert flows(store)[(source.id, "app/agent/loop.py::run_agent#llm_call:BaseChatModel.astream")]["kind"] == "stored_data"
