"""Agent anatomy for TypeScript: prompts, context, memory, tools and library-managed loops (the coding agent's answers
from tests/agent.py)."""

import shutil
from pathlib import Path
from typing import Any

import pytest

from tests.agent import Decide, fixture_agent, scan_with_agent
from vibesecure.graph.sqlite_store import SqliteGraphStore
from vibesecure.l0.coverage import list_files
from vibesecure.l1.pending import PendingItem
from vibesecure.l1.pipeline import L1Result
from vibesecure.schema.graph import EdgeType, NodeType

FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "nextjs-supabase-ai"
RULES = [("streamText", "llm_call", True, ["system", "messages"]), ("ai.tool", "tool_definition", False, []),
         ("openai", "model_config", False, []), (".insert", "db_write", False, ["0"]), (".select", "db_read", True, [])]  # fmt: skip
PACKAGES = {"ai": "llm_client", "@ai-sdk/openai": "llm_client", "@supabase/supabase-js": "db_client"}
STREAM = "app/api/chat/route.ts::POST#llm_call:ai.streamText"
Mapped = tuple[L1Result, SqliteGraphStore, list[PendingItem]]


def decide(root: Path = FIXTURE, is_agent: bool = True, limit: str = "maxSteps: 5") -> Decide:
    """The fixture's agent: labels and classifies, and judges the library-managed loop."""
    return fixture_agent(root, RULES, PACKAGES, {"is_agent_loop": is_agent, "step_limit_quote": limit, "bounded": True, "deferral_quote": "", "confidence": 0.9})


def scan(root: Path, tmp: Path, **kwargs: Any) -> Mapped:
    l1, store, _, asked = scan_with_agent(root, tmp, decide(root, **kwargs))
    return l1, store, asked


@pytest.fixture(scope="module")
def mapped(tmp_path_factory: pytest.TempPathFactory) -> Mapped:
    return scan(FIXTURE, tmp_path_factory.mktemp("w"))


def edges(store: SqliteGraphStore, kind: EdgeType) -> set[tuple[str, str]]:
    return {(e.source, e.target) for e in store.edges(kind)}


def test_a_library_managed_loop_with_its_step_limit_and_tools(mapped: Mapped) -> None:
    _, store, asked = mapped
    loop = store.get_node(f"{STREAM}#loop")
    assert loop is not None and loop.type == NodeType.CONTROL_LOOP
    assert loop.attrs["bounded"] is True and loop.attrs["step_limit"] == "maxSteps: 5" and loop.attrs["managed_by_library"] is True
    agent = store.get_node(f"{STREAM}#agent")
    assert agent is not None and agent.type == NodeType.AGENT
    tool = "lib/tools.ts::tools.saveNote.execute#tool"
    assert (f"{STREAM}#loop", tool) in edges(store, EdgeType.DELEGATES_TO)
    assert (f"{STREAM}#loop", STREAM) in edges(store, EdgeType.INVOKES)
    assert ("app/api/chat/route.ts::POST", f"{STREAM}#agent") in edges(store, EdgeType.INVOKES)
    judged = [i for i in asked if i.kind == "agent" and i.subject == STREAM]
    assert len(judged) == 1 and "saveNote" in judged[0].detail  # one question, naming the functions the call is handed


def test_a_limit_the_code_does_not_contain_is_not_believed(tmp_path: Path) -> None:
    _, store, _ = scan(FIXTURE, tmp_path, limit="maxSteps: 99")
    loop = store.get_node(f"{STREAM}#loop")
    assert loop is not None and loop.attrs["bounded"] is False and loop.attrs["step_limit"] == ""


def test_a_single_model_call_is_not_an_agent(tmp_path: Path) -> None:
    l1, store, _ = scan(FIXTURE, tmp_path, is_agent=False)
    assert store.get_node(f"{STREAM}#loop") is None and store.get_node(f"{STREAM}#agent") is None
    assert l1.harness.counts["agents"] == 0


def test_prompt_text_context_and_the_users_input(mapped: Mapped) -> None:
    _, store, _ = mapped
    prompt = store.get_node("app/api/chat/route.ts::<module>#prompt:1")
    assert prompt is not None and "note-taking assistant" in str(prompt.attrs["excerpt"])
    reads = edges(store, EdgeType.READS_FROM)
    assert (STREAM, prompt.id) in reads
    assert (STREAM, "lib/notes.ts::listNotes#db_read:from.select") in reads  # the notes go into the prompt via JSON.stringify
    llm = store.get_node(STREAM)
    assert llm is not None and llm.attrs["entry_inputs"] == ["app/api/chat/route.ts::POST:req"]  # messages come from req.json()


def test_a_supabase_table_read_into_a_prompt_and_written_is_memory(mapped: Mapped) -> None:
    _, store, _ = mapped
    memory = store.get_node("memory:npm:@supabase/supabase-js/notes")
    assert memory is not None and memory.type == NodeType.MEMORY and memory.attrs["owasp_asi"] == ["ASI06"]
    assert ("lib/notes.ts::saveNote#db_write:from.insert", memory.id) in edges(store, EdgeType.PERSISTS_TO)
    assert (STREAM, memory.id) in edges(store, EdgeType.READS_FROM)


def test_ids_do_not_change_when_lines_are_added_above(tmp_path: Path) -> None:
    copy = tmp_path / "repo"
    shutil.copytree(FIXTURE, copy)
    route = copy / "app" / "api" / "chat" / "route.ts"
    route.write_text("// a comment\n\n\n" + route.read_text(encoding="utf-8"), encoding="utf-8")
    _, before, _ = scan(FIXTURE, tmp_path / "a")
    _, after, _ = scan(copy, tmp_path / "b")
    harness = {NodeType.AGENT, NodeType.CONTROL_LOOP, NodeType.TOOL, NodeType.PROMPT, NodeType.MEMORY}
    assert {n.id for n in before.nodes() if n.type in harness} == {n.id for n in after.nodes() if n.type in harness}


def test_content_tracing_through_template_strings_destructuring_and_callbacks(tmp_path: Path) -> None:
    from vibesecure.l1.harness.content import ContentTracer
    from vibesecure.l1.inventory import build_inventory
    from vibesecure.l1.resolve import build_code_graph

    root = tmp_path / "repo"
    root.mkdir()
    (root / "a.ts").write_text(
        'import { generate } from "./b";\n'
        "export function run(input: string) {\n"
        '  const rows = ["alpha item", "beta item"];\n'
        "  const joined = rows.map((r) => `entry: ${r}`);\n"
        "  return generate({ text: joined, other: input });\n"
        "}\n", encoding="utf-8")  # fmt: skip
    (root / "b.ts").write_text(
        "export function generate({ text, other }: { text: string[]; other: string }) {\n"
        '  const prompt = "Summarise the following items for the user: " + text;\n'
        "  return prompt;\n"
        "}\n", encoding="utf-8")  # fmt: skip
    files = list_files(root)
    cg = build_code_graph(root, files, build_inventory(root, files), tmp_path / "w")
    ret = next(r for r in cg.structures["b.ts"].returns if r.scope == "b.ts::generate")
    origins = ContentTracer(cg, {}).trace("b.ts", "b.ts::generate", ret.value.start_byte, ret.value.end_byte)
    texts = {o.detail for o in origins if o.kind == "text"}
    assert any("Summarise the following" in t for t in texts)
    assert any("entry:" in t for t in texts) and any("alpha item" in t for t in texts)  # callback parameter -> the array's elements
    assert not any(o.kind == "parameter" for o in origins)  # `other` (the caller's input) is not the `text` property


def test_whether_a_library_function_loops_is_asked_at_one_call_and_used_at_every_call_of_it(tmp_path: Path) -> None:
    root = tmp_path / "repo"
    shutil.copytree(FIXTURE, root, ignore=shutil.ignore_patterns("node_modules"))
    (root / "app" / "api" / "chat2").mkdir(parents=True)
    shutil.copy(root / "app" / "api" / "chat" / "route.ts", root / "app" / "api" / "chat2" / "route.ts")  # the same call a second time
    l1, store, asked = scan(root, tmp_path / "w")
    about_loops = [i for i in asked if i.kind == "agent" and "handed tools" in i.why]
    assert len({i.id for i in about_loops}) == 1  # one question for ai.streamText, not one per call
    managed = [n for n in store.nodes(NodeType.AGENT) if n.attrs.get("managed_by_library")]
    assert {n.attrs["model_call"].split("::")[0] for n in managed} == {"app/api/chat/route.ts", "app/api/chat2/route.ts"}  # type: ignore[union-attr]
    assert all(n.attrs["bounded"] for n in store.nodes(NodeType.CONTROL_LOOP) if n.attrs.get("managed_by_library"))  # the limit quote is in each call's own code
