"""Typed prompt segments: where input lands in a model call, and what it is (no model)."""

from typing import Any

import pytest

from tests.test_flows import STREAM, py, ts  # noqa: F401  (fixtures)
from vibesecure.graph.sqlite_store import SqliteGraphStore
from vibesecure.l1.harness.content import ContentTracer
from vibesecure.l1.harness.segments import argument_segment, content_kind, role_from_symbol, role_from_word, segment_of
from vibesecure.l1.parse import parse_source, walk
from vibesecure.l1.pipeline import L1Result
from vibesecure.schema.graph import EdgeType

RUN = "app/agent/loop.py::run_agent#llm_call:BaseChatModel.astream"


def test_a_role_word_maps_to_a_segment() -> None:
    assert [role_from_word(w) for w in ("system", "'developer'", '"User"', "human", "assistant", "AI", "tool", "function")] == [
        "system", "system", "user", "user", "assistant", "assistant", "tool_result", "tool_result",
    ]  # fmt: skip
    assert role_from_word("narrator") == "" and role_from_word("") == ""


def test_a_message_constructor_names_its_role() -> None:
    assert role_from_symbol("langchain_core.messages.system.SystemMessage") == "system"
    assert role_from_symbol("langchain_core.messages.human.HumanMessage") == "user"
    assert role_from_symbol("langchain_core.messages.ai.AIMessageChunk") == "assistant"
    assert role_from_symbol("openai.types.chat.ChatCompletionToolMessageParam") == "tool_result"
    assert role_from_symbol("openai.types.chat.ChatCompletionDeveloperMessageParam") == "system"
    assert role_from_symbol("some.module.UserWarning") == "" and role_from_symbol("builtins.list") == ""


def test_an_argument_name_types_where_content_lands() -> None:
    assert [argument_segment(k) for k in ("system", "instructions", "messages", "prompt", "query", "temperature", None)] == [
        "system", "system", "messages", "user", "user", "", "",
    ]  # fmt: skip


def test_the_role_beside_the_content_wins_over_the_argument_name() -> None:
    assert segment_of("system", "messages") == ("system", "role written beside it")
    assert segment_of("", "system") == ("system", "argument system")
    assert segment_of("", None) == ("input", "no role or argument name")
    assert segment_of("", "temperature")[0] == "input"  # a name nobody uses never gives a wrong role


def test_content_kind_says_what_it_is() -> None:
    assert content_kind("tool_result", "app.py::tool") == "tool_result"
    assert content_kind("operation", "vector_query|x") == "context" and content_kind("operation", "db_read|x") == "context"
    assert content_kind("operation", "llm_call|x") == "model_output"
    assert [content_kind(k, "") for k in ("text", "parameter", "field")] == ["text", "parameter", "value"]


class _Stub:
    """Just enough of a tracer to read a message's role from a parsed literal."""

    def __init__(self, source: str, path: str) -> None:
        self.pf = parse_source(path, source.encode())
        assert self.pf is not None

    def _text(self, file: str, node: Any) -> str:
        return self.pf.text(node)  # type: ignore[union-attr]

    def role(self, node_type: str, nth: int = 0) -> str:
        assert self.pf is not None
        node = [n for n in walk(self.pf.root) if n.type == node_type][nth]
        return ContentTracer._message_role(self, "a", node)  # type: ignore[arg-type]


@pytest.mark.parametrize(
    ("source", "path", "node_type", "expected"),
    [
        ('m = {"role": "system", "content": x}\n', "a.py", "dictionary", "system"),
        ("m = {'role': 'user', 'content': x}\n", "a.py", "dictionary", "user"),
        ('m = {"role": "tool", "content": x}\n', "a.py", "dictionary", "tool_result"),
        ('m = {"role": role_var, "content": x}\n', "a.py", "dictionary", ""),  # not a literal: no role claimed
        ('m = {"content": x}\n', "a.py", "dictionary", ""),
        ('const m = { role: "assistant", content: x };\n', "a.ts", "object", "assistant"),
        ('const m = { "role": "developer", content: x };\n', "a.ts", "object", "system"),
    ],
)
def test_a_dict_or_object_message_gives_its_role(source: str, path: str, node_type: str, expected: str) -> None:
    assert _Stub(source, path).role(node_type) == expected


def edges_from(store: SqliteGraphStore, source: str, kind: EdgeType) -> list[dict[str, Any]]:
    return [dict(e.attrs) | {"target": e.target} for e in store.edges(kind) if e.source == source and "segment" in e.attrs]


def test_in_the_typescript_app_the_system_text_and_database_rows_land_in_the_system_segment(ts: tuple[L1Result, SqliteGraphStore]) -> None:  # noqa: F811
    _, store = ts
    reads = {a["role"] + ":" + a["content"]: a for a in edges_from(store, STREAM, EdgeType.READS_FROM)}
    assert reads["prompt:text"]["segment"] == "system" and reads["prompt:text"]["segment_basis"] == "argument system"
    assert reads["context:context"]["segment"] == "system" and reads["context:context"]["operation"] == "db_read"


def test_untrusted_flows_into_a_model_call_say_which_segment_they_land_in(ts: tuple[L1Result, SqliteGraphStore]) -> None:  # noqa: F811
    _, store = ts
    flows = {(e.source.split("::")[-1], e.target): e.attrs for e in store.edges(EdgeType.PASSES_UNTRUSTED_TO) if "sink_operation" in e.attrs}
    assert flows[("POST#source:req", STREAM)]["segment"] == "messages"  # the request body is the message list
    stored = flows[("listNotes#db_read:from.select#source", STREAM)]
    assert stored["kind"] == "stored_data" and stored["segment"] == "system"  # stored rows interpolated into the system prompt


def test_flows_into_other_sinks_carry_no_segment(ts: tuple[L1Result, SqliteGraphStore]) -> None:  # noqa: F811
    _, store = ts
    other = [e for e in store.edges(EdgeType.PASSES_UNTRUSTED_TO) if e.attrs.get("sink_operation") not in (None, "llm_call", "agent_run")]
    assert other and all("segment" not in e.attrs for e in other)


def test_in_the_python_app_roles_come_from_the_message_constructors(py: tuple[L1Result, SqliteGraphStore]) -> None:  # noqa: F811
    _, store = py
    by = {(a["role"], a["content"]): a for a in edges_from(store, RUN, EdgeType.READS_FROM)}
    assert by[("prompt", "text")]["segment"] == "system" and by[("prompt", "text")]["segment_basis"] == "role written beside it"
    assert by[("context", "context")]["segment"] == "user"  # history rows are wrapped in HumanMessage
    tools = [a for a in edges_from(store, RUN, EdgeType.READS_FROM) if a["role"] == "tool_result"]
    assert tools and all(a["segment"] == "tool_result" and a["content"] == "tool_result" for a in tools)
    flows = {e.source.split("::")[-1]: e.attrs for e in store.edges(EdgeType.PASSES_UNTRUSTED_TO) if e.target == RUN and "sink_operation" in e.attrs}
    assert flows["chat#source:message"]["segment"] == "user"
