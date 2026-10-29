"""Request and tool schemas: the typed parameters of handlers and tools as inputs (no model)."""

from pathlib import Path

import pytest

from tests.test_flows import py  # noqa: F401  (fixture)
from vibesecure.graph.sqlite_store import SqliteGraphStore
from vibesecure.l0.coverage import list_files
from vibesecure.l1.endpoints import EndpointDef
from vibesecure.l1.harness.inputs import ParamInputs, build_param_inputs
from vibesecure.l1.inventory import build_inventory
from vibesecure.l1.pipeline import L1Result
from vibesecure.l1.resolve import CodeGraph, build_code_graph
from vibesecure.schema.graph import EdgeType, Node, NodeType

APP = """\
from typing import Optional

from pydantic import BaseModel


class Item(BaseModel):
    title: str
    body: str = ""
    tags: list[str]


class Dup:
    a: int


def create(item: Item, limit: int = 10, other: Optional[Item] = None, *rest, **kw):
    return item


def plain(name: str, count, res, next, self=None):
    return name


def lookup(query: str, depth: int = 2):
    return query
"""

TS = """\
export async function POST(req: Request, { params }: { params: { id: string } }, opts?: Options, ...more: string[]) {
  return new Response(String(params.id));
}

export const GET = (a, b = 1) => a;
"""


def endpoint(handler_id: str, file: str) -> EndpointDef:
    return EndpointDef(file=file, method="POST", path="/x", handler=handler_id.split("::")[-1], package="pypi:fastapi",
                       start_line=1, end_line=1, start_byte=0, end_byte=1, handler_id=handler_id)  # fmt: skip


def graph(tmp: Path, files: dict[str, str]) -> CodeGraph:
    root = tmp / "repo"
    for rel, text in files.items():
        (root / rel).parent.mkdir(parents=True, exist_ok=True)
        (root / rel).write_bytes(text.encode())
    listed = list_files(root)
    cg = build_code_graph(root, listed, build_inventory(root, listed), tmp / "work")
    assert cg is not None
    return cg


@pytest.fixture(scope="module")
def built(tmp_path_factory: pytest.TempPathFactory) -> ParamInputs:
    cg = graph(tmp_path_factory.mktemp("params"), {"app.py": APP})
    return build_param_inputs(cg, [endpoint("app.py::create", "app.py"), endpoint("app.py::plain", "app.py")], {"app.py::lookup": "app.py::lookup#tool"})


def by_id(result: ParamInputs) -> dict[str, Node]:
    return {n.id: n for n in result.nodes}


def test_a_handler_parameter_is_a_request_input_with_its_declared_type(built: ParamInputs) -> None:
    n = by_id(built)["input:request:app.py::plain#name"]
    assert n.type == NodeType.RUNTIME_INPUT and n.attrs["kind"] == "request_param" and n.attrs["trust"] == "attacker"
    assert (n.attrs["type"], n.attrs["typed"], n.attrs["required"], n.attrs["has_default"]) == ("str", True, True, False)
    untyped = by_id(built)["input:request:app.py::plain#count"]
    assert untyped.attrs["typed"] is False and untyped.attrs["type"] == "" and untyped.attrs["required"] is True


def test_defaults_variadics_and_the_names_a_framework_fills_in(built: ParamInputs) -> None:
    ids = by_id(built)
    limit = ids["input:request:app.py::create#limit"]
    assert limit.attrs["has_default"] is True and limit.attrs["required"] is False and limit.attrs["type"] == "int"
    assert ids["input:request:app.py::create#rest"].attrs["variadic"] is True
    assert ids["input:request:app.py::create#kw"].attrs["required"] is False
    for skipped in ("res", "next", "self"):
        assert f"input:request:app.py::plain#{skipped}" not in ids


def test_a_repo_class_named_in_the_annotation_gives_the_shape(built: ParamInputs) -> None:
    item = by_id(built)["input:request:app.py::create#item"]
    assert item.attrs["schema_class"] == "app.py::Item" and item.attrs["schema_bases"] == ["BaseModel"]
    assert item.attrs["schema_fields"] == [
        {"name": "title", "type": "str", "required": True},
        {"name": "body", "type": "str", "required": False},
        {"name": "tags", "type": "list[str]", "required": True},
    ]
    assert by_id(built)["input:request:app.py::create#other"].attrs["schema_class"] == "app.py::Item"  # Optional[Item]
    assert "schema_class" not in by_id(built)["input:request:app.py::plain#name"].attrs  # str is not a schema


def test_tool_function_parameters_are_inputs_the_model_chooses(built: ParamInputs) -> None:
    q = by_id(built)["input:tool:app.py::lookup#query"]
    assert q.attrs["kind"] == "tool_param" and q.attrs["trust"] == "model" and q.attrs["owasp_asi"] == ["ASI02"]
    assert by_id(built)["input:tool:app.py::lookup#depth"].attrs["required"] is False
    assert built.tool_params == 2 and built.request_params == len([n for n in built.nodes if n.attrs["kind"] == "request_param"])


def test_each_function_reads_its_inputs(built: ParamInputs) -> None:
    edges = {(e.source, e.target) for e in built.edges if e.type == EdgeType.READS_INPUT}
    assert ("app.py::plain", "input:request:app.py::plain#name") in edges and ("app.py::lookup", "input:tool:app.py::lookup#query") in edges
    assert len(edges) == len(built.nodes)


def test_evidence_is_the_parameter_itself(built: ParamInputs) -> None:
    n = by_id(built)["input:request:app.py::create#limit"]
    span = n.evidence.span
    assert span is not None and span.start_byte is not None and span.end_byte is not None
    assert APP.encode()[span.start_byte : span.end_byte] == b"limit: int = 10"
    assert n.evidence.start_line == 16


def test_two_classes_sharing_a_name_are_not_guessed(tmp_path: Path) -> None:
    files = {"a.py": "class Thing:\n    x: int\n", "b.py": "class Thing:\n    y: int\n", "c.py": "def h(t: Thing):\n    return t\n"}
    cg = graph(tmp_path, files)
    out = build_param_inputs(cg, [endpoint("c.py::h", "c.py")], {})
    assert "schema_class" not in by_id(out)["input:request:c.py::h#t"].attrs


def test_typescript_handler_parameters(tmp_path: Path) -> None:
    cg = graph(tmp_path, {"route.ts": TS})
    out = build_param_inputs(cg, [endpoint("route.ts::POST", "route.ts"), endpoint("route.ts::GET", "route.ts")], {})
    ids = by_id(out)
    assert ids["input:request:route.ts::POST#req"].attrs["type"] == "Request"
    destructured = ids["input:request:route.ts::POST#{params}"]
    assert destructured.attrs["typed"] is True and "id" in str(destructured.attrs["type"])
    assert ids["input:request:route.ts::POST#opts"].attrs["required"] is False  # `opts?: Options`
    assert ids["input:request:route.ts::POST#more"].attrs["variadic"] is True
    assert ids["input:request:route.ts::GET#b"].attrs["has_default"] is True


def test_ids_do_not_move_when_lines_are_added_above(tmp_path: Path) -> None:
    first = build_param_inputs(graph(tmp_path / "a", {"app.py": APP}), [endpoint("app.py::create", "app.py")], {})
    second = build_param_inputs(graph(tmp_path / "b", {"app.py": "# one\n# two\n" + APP}), [endpoint("app.py::create", "app.py")], {})
    assert sorted(by_id(first)) == sorted(by_id(second)) and by_id(first)


def test_the_scan_stores_request_parameters_of_the_fixture(py: tuple[L1Result, SqliteGraphStore]) -> None:  # noqa: F811
    l1, store = py
    message = store.get_node("input:request:app/api.py::chat#message")
    assert message is not None and message.attrs["type"] == "str" and message.attrs["required"] is True
    assert store.get_node("input:request:app/api.py::chat#user") is None  # `= Depends(get_current_user)`: a repo function, so injected
    assert store.get_node("input:request:app/api.py::search#indexer") is None  # an alias of a Depends on a repo function
    # `Depends(lambda: None)` hands no repo function, so the helper shared with the flow stage cannot tell it is injected:
    # the parameter is kept as declared, which is the cautious side.
    agent = store.get_node("input:request:app/api.py::chat#agent")
    assert agent is not None and agent.attrs["type"] == "AgentDep"
    assert ("app/api.py::chat", "input:request:app/api.py::chat#message") in {(e.source, e.target) for e in store.edges(EdgeType.READS_INPUT)}
    assert l1.harness.counts["request_params"] >= 3
