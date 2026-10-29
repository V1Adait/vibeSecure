"""Tools as full objects: description, parameters, privilege and approver (no model)."""

from pathlib import Path

import pytest

from tests.helpers import edge, node
from tests.test_flows import INSERT, py, ts  # noqa: F401  (fixtures)
from vibesecure.graph.sqlite_store import SqliteGraphStore
from vibesecure.l0.coverage import list_files
from vibesecure.l1.harness.inputs import ParamInputs
from vibesecure.l1.harness.tools import enrich_tools
from vibesecure.l1.inventory import build_inventory
from vibesecure.l1.operations import OperationGraph
from vibesecure.l1.pipeline import L1Result
from vibesecure.l1.resolve import CodeGraph, build_code_graph
from vibesecure.schema.graph import Edge, EdgeType, Node, NodeType

PY = '''\
def helper(cmd):
    return cmd


def reader(path):
    return path


def run_it(cmd, force=False):
    """Run a command for the user.

    Used by the shell tool.
    """
    return helper(cmd)


def look(path):
    return reader(path)


def nothing(x):
    return x
'''

JS = """\
/** Look things up for the model. */
export function lookup(query) {
  return query;
}

export const nodoc = (a) => a;
"""


def graph(tmp: Path, files: dict[str, str]) -> CodeGraph:
    root = tmp / "repo"
    for rel, text in files.items():
        (root / rel).parent.mkdir(parents=True, exist_ok=True)
        (root / rel).write_bytes(text.encode())
    listed = list_files(root)
    cg = build_code_graph(root, listed, build_inventory(root, listed), tmp / "work")
    assert cg is not None
    return cg


def tool(function: str, **attrs: object) -> Node:
    return node(f"{function}#tool", NodeType.TOOL).model_copy(update={"attrs": {"function": function, **attrs}})


def op(op_id: str, operation: str, **attrs: object) -> Node:
    return node(op_id, NodeType.OPERATION).model_copy(update={"attrs": {"operation": operation, **attrs}})


def invokes(caller: str, op_id: str, operation: str) -> Edge:
    return edge(caller, op_id, EdgeType.INVOKES).model_copy(update={"attrs": {"operation": operation}})


def param(function: str, name: str, type_: str = "str", required: bool = True) -> Node:
    return node(f"input:tool:{function}#{name}", NodeType.RUNTIME_INPUT).model_copy(
        update={"attrs": {"kind": "tool_param", "function": function, "param": name, "type": type_, "required": required}}
    )


@pytest.fixture(scope="module")
def built(tmp_path_factory: pytest.TempPathFactory) -> dict[str, Node]:
    cg = graph(tmp_path_factory.mktemp("tools"), {"app.py": PY, "lib.js": JS})
    shell, read = op("app.py::helper#shell:run", "shell"), op("app.py::reader#file_read:open", "file_read")
    ops = OperationGraph(nodes=[shell, read], edges=[invokes("app.py::helper", shell.id, "shell"), invokes("app.py::reader", read.id, "file_read")])
    tools = [tool("app.py::run_it"), tool("app.py::look"), tool("app.py::nothing"), tool("lib.js::lookup"), tool("lib.js::nodoc"), tool("gone.py::missing")]
    approvals = [edge("gate:confirm", "app.py::run_it#tool", EdgeType.APPROVES)]
    params = ParamInputs(nodes=[param("app.py::run_it", "cmd"), param("app.py::run_it", "force", "bool", False)])
    return {n.id: n for n in enrich_tools(cg, tools, ops, approvals, params)}


def test_privilege_is_the_strongest_thing_the_tools_code_can_reach(built: dict[str, Node]) -> None:
    run = built["app.py::run_it#tool"].attrs
    assert run["privilege"] == "execute" and run["capabilities"] == ["shell"] and run["reaches"] == ["app.py::helper#shell:run"]  # through helper()
    look = built["app.py::look#tool"].attrs
    assert look["privilege"] == "read" and look["capabilities"] == ["file_read"]
    assert built["app.py::nothing#tool"].attrs["privilege"] == "none" and built["app.py::nothing#tool"].attrs["reaches"] == []


def test_a_docstring_describes_the_tool(built: dict[str, Node]) -> None:
    run = built["app.py::run_it#tool"].attrs
    assert run["description"] == "Run a command for the user. Used by the shell tool." and run["description_source"] == "docstring"
    assert built["app.py::nothing#tool"].attrs["description_source"] == "none" and built["app.py::nothing#tool"].attrs["description"] == ""


def test_a_doc_comment_describes_a_javascript_tool(built: dict[str, Node]) -> None:
    assert built["lib.js::lookup#tool"].attrs["description"] == "Look things up for the model."
    assert built["lib.js::nodoc#tool"].attrs["description_source"] == "none"


def test_a_description_given_where_the_tool_is_defined_wins(tmp_path: Path) -> None:
    cg = graph(tmp_path, {"app.py": PY})
    definer = op("app.py::<module>#tool_definition:tool", "tool_definition", arguments=[
        {"keyword": "description", "kind": "literal", "value_type": "string", "value": "Does the thing"},
        {"keyword": "name", "kind": "literal", "value_type": "string", "value": "run"},
    ])  # fmt: skip
    ops = OperationGraph(nodes=[definer], edges=[edge(definer.id, "app.py::run_it#tool", EdgeType.DELEGATES_TO)])
    (out,) = enrich_tools(cg, [tool("app.py::run_it")], ops, [], ParamInputs())
    assert out.attrs["description"] == "Does the thing" and out.attrs["description_source"] == "definition"


def test_parameters_come_from_the_tool_schema_pass(built: dict[str, Node]) -> None:
    assert built["app.py::run_it#tool"].attrs["parameters"] == [
        {"name": "cmd", "type": "str", "required": True},
        {"name": "force", "type": "bool", "required": False},
    ]
    assert built["app.py::look#tool"].attrs["parameters"] == []


def test_the_approver_is_whoever_approves_the_tool(built: dict[str, Node]) -> None:
    run = built["app.py::run_it#tool"].attrs
    assert run["approved_by"] == ["gate:confirm"] and run["needs_approval"] is True
    assert built["app.py::look#tool"].attrs["approved_by"] == [] and built["app.py::look#tool"].attrs["needs_approval"] is False


def test_existing_attributes_are_kept_and_a_tool_with_no_known_function_is_skipped(built: dict[str, Node], tmp_path: Path) -> None:
    cg = graph(tmp_path, {"app.py": PY})
    (kept,) = enrich_tools(cg, [tool("app.py::nothing", exposed_over="mcp", owasp_asi=["ASI02"])], OperationGraph(), [], ParamInputs())
    assert kept.attrs["exposed_over"] == "mcp" and kept.attrs["owasp_asi"] == ["ASI02"] and kept.id == "app.py::nothing#tool"
    assert "gone.py::missing#tool" not in built


def test_the_strongest_tier_wins_when_several_are_reached(tmp_path: Path) -> None:
    cg = graph(tmp_path, {"app.py": PY})
    ops = OperationGraph(
        nodes=[op("a", "db_read"), op("b", "db_write"), op("c", "http_request")],
        edges=[invokes("app.py::reader", "a", "db_read"), invokes("app.py::helper", "b", "db_write"), invokes("app.py::run_it", "c", "http_request")],
    )
    (out,) = enrich_tools(cg, [tool("app.py::run_it")], ops, [], ParamInputs())
    assert out.attrs["privilege"] == "write" and out.attrs["capabilities"] == ["db_write", "http_request"] and out.attrs["reaches"] == ["b", "c"]


def test_the_typescript_tool_is_a_full_object(ts: tuple[L1Result, SqliteGraphStore]) -> None:  # noqa: F811
    _, store = ts
    tool_node = store.get_node("lib/tools.ts::tools.saveNote.execute#tool")
    assert tool_node is not None
    a = tool_node.attrs
    assert a["description"] == "Save a note for the user" and a["description_source"] == "definition"
    assert a["privilege"] == "write" and a["capabilities"] == ["db_write"] and INSERT in str(a["reaches"])
    parameters = a["parameters"]
    assert a["needs_approval"] is False and isinstance(parameters, list) and [p["name"] for p in parameters if isinstance(p, dict)] == ["{text}"]


def test_the_python_tools_know_which_one_needs_approval(py: tuple[L1Result, SqliteGraphStore]) -> None:  # noqa: F811
    _, store = py
    delete, search = store.get_node("app/agent/tools_impl.py::delete_row#tool"), store.get_node("app/agent/tools_impl.py::search#tool")
    assert delete is not None and search is not None
    assert delete.attrs["needs_approval"] is True and delete.attrs["approved_by"] == ["app/api.py::endpoint:POST /actions/{action_id}/confirm#approval"]
    assert search.attrs["needs_approval"] is False
    assert delete.attrs["privilege"] == "none"  # the fixture's tools only build strings
