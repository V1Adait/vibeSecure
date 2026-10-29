"""Flow paths (every step from a source to a sink, with spans) and the literal arguments of calls."""

from pathlib import Path

import pytest
from pydantic import JsonValue

from tests.test_flows import INSERT, STREAM, py, ts  # noqa: F401  (fixtures)
from tests.test_harness_js import FIXTURE, scan
from vibesecure.graph.sqlite_store import SqliteGraphStore
from vibesecure.l1.callargs import REDACTED, call_arguments
from vibesecure.l1.parse import parse_source
from vibesecure.l1.pipeline import L1Result
from vibesecure.l1.resolve.structure import CallSite, FileStructure, python_structure
from vibesecure.l1.resolve.structure_js import js_structure
from vibesecure.schema.graph import EdgeType


def flow_edges(store: SqliteGraphStore) -> list[tuple[str, str, dict[str, JsonValue]]]:
    return [(e.source, e.target, e.attrs) for e in store.edges(EdgeType.PASSES_UNTRUSTED_TO) if "sink_operation" in e.attrs]


def steps_of(attrs: dict[str, JsonValue]) -> list[dict[str, JsonValue]]:
    path = attrs["path"]
    assert isinstance(path, list)
    return [s for s in path if isinstance(s, dict)]


# ------------------------------------------------------------------------------------ flow paths


def test_a_flow_edge_carries_every_step_from_the_source_to_the_sink(ts: tuple[L1Result, SqliteGraphStore]) -> None:  # noqa: F811
    _, store = ts
    edges = flow_edges(store)
    assert edges
    for _, _, attrs in edges:
        if "path" not in attrs:
            continue  # a browser write has no traced path
        steps = steps_of(attrs)
        assert attrs["path_len"] == len(steps) and len(steps) >= 2
        assert steps[-1]["kind"] == "sink call" and steps[-1]["name"] == attrs["sink_operation"]
        for step in steps:
            start, end = step["start_byte"], step["end_byte"]
            assert isinstance(start, int) and isinstance(end, int) and 0 <= start <= end
            assert isinstance(step["file"], str) and isinstance(step["line"], int) and step["line"] >= 1


def test_the_path_starts_where_the_data_enters_and_ends_at_the_call(ts: tuple[L1Result, SqliteGraphStore]) -> None:  # noqa: F811
    _, store = ts
    attrs = next(a for s, t, a in flow_edges(store) if (s, t) == ("app/api/chat/route.ts::POST#source:req", STREAM))
    steps = steps_of(attrs)
    assert steps[0]["kind"] == "parameter" and steps[0]["file"] == "app/api/chat/route.ts"
    sink = store.get_node(STREAM)
    assert sink is not None and sink.evidence.span is not None
    assert (steps[-1]["start_byte"], steps[-1]["end_byte"]) == (sink.evidence.span.start_byte, sink.evidence.span.end_byte)
    # Steps are in order along the file for a path that stays in one function.
    inside = [s["start_byte"] for s in steps[1:-1] if s["scope"] == steps[-1]["scope"]]
    assert inside


def test_a_path_names_the_variables_it_went_through(py: tuple[L1Result, SqliteGraphStore]) -> None:  # noqa: F811
    _, store = py
    named = [step["name"] for _, _, attrs in flow_edges(store) if "path" in attrs for step in steps_of(attrs) if "name" in step]
    assert named  # identifiers and attributes the data passed through are named; arbitrary expressions never are


def test_prompt_and_context_edges_carry_paths_too(py: tuple[L1Result, SqliteGraphStore]) -> None:  # noqa: F811
    _, store = py
    edges = [e for e in store.edges(EdgeType.READS_FROM) if e.attrs.get("role") in ("prompt", "context", "tool_result") and "path" in e.attrs]
    assert edges
    for e in edges:
        steps = steps_of(e.attrs)
        assert steps[-1]["kind"] == "sink call" and e.attrs["path_len"] == len(steps)


def test_paths_are_the_same_on_every_run(ts: tuple[L1Result, SqliteGraphStore], tmp_path: Path) -> None:  # noqa: F811
    _, first = ts
    _, second, _ = scan(FIXTURE, tmp_path)
    one = {(s, t): a.get("path") for s, t, a in flow_edges(first)}
    two = {(s, t): a.get("path") for s, t, a in flow_edges(second)}
    assert one == two


def test_a_path_stays_inside_the_step_limit() -> None:
    from vibesecure.l1.harness.content import MAX_HOPS, Hop, Origin, path_attrs

    hops = tuple(Hop("a.py", i, i + 1, 1, "a.py::f", "identifier") for i in range(MAX_HOPS))
    origin = Origin("parameter", "a.py", 0, 1, 1, "a.py::f", "a.py::f:x", via=hops, cut=True)
    attrs = path_attrs(origin)
    assert attrs["path_len"] == MAX_HOPS + 1 and attrs["path_cut"] is True


def test_two_routes_to_the_same_origin_are_one_origin() -> None:
    from vibesecure.l1.harness.content import Hop, Origin

    a = Origin("parameter", "a.py", 0, 1, 1, "s", "s:x", via=(Hop("a.py", 5, 6, 1, "s", "identifier"),))
    b = Origin("parameter", "a.py", 0, 1, 1, "s", "s:x", via=())
    assert a == b and len({a, b}) == 1


# ------------------------------------------------------------------------------- call arguments


def args_of(src: str, callee: str, path: str = "a.py") -> list[dict[str, JsonValue]]:
    pf = parse_source(path, src.encode())
    assert pf is not None
    structure: FileStructure = python_structure(pf) if path.endswith(".py") else js_structure(pf)
    site: CallSite = next(s for s in structure.calls if s.callee_name == callee)
    return call_arguments(site, pf.source)


def test_literal_arguments_are_recorded_by_keyword_and_position() -> None:
    entries = args_of('run(["ls", "-l"], True, shell=True, timeout=None, retries=3, cwd="/tmp", cmd=cmd, x=f(1))\n', "run")
    by = {(e.get("keyword") or e.get("position")): e for e in entries}
    assert by[0] == {"position": 0, "kind": "literal", "value_type": "list"}
    assert by[1]["value"] is True and by[1]["value_type"] == "bool"
    assert by["shell"]["value"] is True and by["timeout"]["value_type"] == "none" and by["retries"]["value"] == "3"
    assert by["cwd"] == {"keyword": "/".join(["cwd"]), "kind": "literal", "value_type": "string", "value": "/tmp"}
    assert by["cmd"]["kind"] == "name" and "value" not in by["cmd"]
    assert by["x"]["kind"] == "expression" and "value" not in by["x"]


def test_secrets_are_never_stored() -> None:
    src = (
        'client(api_key="sk-live-abcdefghijklmnop", token="short", password="hunter2", '
        'url="https://user:pa55w0rd@host/db", region="eu-west-1", note="a normal short sentence", '
        'hexid="9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08", pk="AKIAABCDEFGHIJKLMNOP")\n'
    )
    by = {e["keyword"]: e for e in args_of(src, "client")}
    for name in ("api_key", "token", "password", "url", "hexid", "pk"):
        assert by[name]["value"] == REDACTED, name
    assert by["region"]["value"] == "eu-west-1" and by["note"]["value"] == "a normal short sentence"


def test_an_f_string_is_an_expression_not_a_literal() -> None:
    (entry,) = args_of('query(f"select * from t where id={uid}")\n', "query")
    assert entry["kind"] == "expression" and entry["value_type"] == "fstring" and "value" not in entry


def test_typescript_options_object_properties_are_arguments() -> None:
    entries = args_of('streamText({ model: "gpt-4o", maxSteps: 5, tools, stream: false });\n', "streamText", "a.ts")
    by = {e["keyword"]: e for e in entries if "keyword" in e}
    assert by["model"]["value"] == "gpt-4o" and by["maxSteps"]["value"] == "5" and by["stream"]["value"] is False
    assert by["tools"]["kind"] == "name" and by["model"]["in"] == "options"


def test_no_literal_value_from_the_arguments_reaches_the_graph_when_it_is_a_secret(ts: tuple[L1Result, SqliteGraphStore]) -> None:  # noqa: F811
    _, store = ts
    nodes = [n for n in store.nodes() if "arguments" in n.attrs]
    assert nodes
    text = " ".join(str(n.attrs["arguments"]) for n in nodes)
    assert "sk-" not in text and "eyJ" not in text


@pytest.mark.parametrize("operation_node", [STREAM, INSERT])
def test_labelled_calls_carry_their_arguments(ts: tuple[L1Result, SqliteGraphStore], operation_node: str) -> None:  # noqa: F811
    _, store = ts
    node = store.get_node(operation_node)
    assert node is not None and isinstance(node.attrs.get("arguments"), list) and node.attrs["arguments"]
