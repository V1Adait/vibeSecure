"""Identity and tenancy: who a request runs as, and whether what it touches is kept per user (no model)."""

from pathlib import Path
from typing import Any, cast

import pytest
from pydantic import JsonValue

from tests.helpers import edge
from tests.test_defences import APP, Built
from tests.test_flows import STREAM, py, ts  # noqa: F401  (fixtures)
from tests.test_tools import graph
from vibesecure.graph.sqlite_store import SqliteGraphStore
from vibesecure.l1.endpoints import EndpointDef
from vibesecure.l1.harness.identity import build_identity, tenancy_of
from vibesecure.l1.operations import OperationGraph
from vibesecure.l1.pipeline import L1Result
from vibesecure.l1.runtime_inputs import EnvRead
from vibesecure.schema.graph import EdgeType, Node, NodeType

# ----------------------------------------------------------------------------- reading a query


@pytest.mark.parametrize(
    ("text", "status", "names"),
    [
        ("db.fetch('SELECT * FROM notes WHERE user_id = $1', uid)", "identity_filtered", ["uid", "user_id"]),
        ("db.fetch('SELECT user_id, body FROM notes WHERE id = $1', note_id)", "identity_mentioned", ["user_id"]),
        ("db.execute('INSERT INTO notes (user_id, body) VALUES ($1, $2)', uid, body)", "identity_mentioned", ["uid", "user_id"]),
        ('supabase.from("notes").select("*").eq("user_id", userId)', "identity_filtered", ["userId", "user_id"]),
        ('supabase.from("notes").select("*").eq("id", noteId)', "filtered_other", []),
        ("db.query(Note).filter(Note.owner_id == current_user.id)", "identity_filtered", ["Note.owner_id", "current_user.id"]),
        ('index.query(vector, namespace=f"user-{uid}")', "identity_filtered", ["uid"]),
        ("prisma.note.findMany({ where: { ownerId: session.user.id } })", "identity_filtered", ["ownerId", "session.user.id"]),
        ("db.fetch('SELECT * FROM notes WHERE guid = $1', g)", "filtered_other", []),
        ("db.fetch('SELECT * FROM notes')", "no_filter_seen", []),
        ("db.execute(query)", "unreadable", []),
        ("collection.find(filters)", "unreadable", []),
    ],
)
def test_a_query_is_read_for_names_that_stand_for_a_user_and_for_a_filter(text: str, status: str, names: list[str]) -> None:
    result = tenancy_of(text)
    assert result["status"] == status and sorted(result["identity_names"]) == sorted(names)


# -------------------------------------------------------------------------- entry points, by hand


def endpoint(handler_id: str) -> EndpointDef:
    return EndpointDef(file="app.py", method="GET", path="/x", handler=handler_id.split("::")[-1], package="pypi:fastapi",
                       start_line=1, end_line=1, start_byte=0, end_byte=1, handler_id=handler_id)  # fmt: skip


@pytest.fixture(scope="module")
def app(tmp_path_factory: pytest.TempPathFactory) -> Built:
    return Built(graph(tmp_path_factory.mktemp("ident"), {"app.py": APP}))


def identity(app: Built, endpoints: list[str], extra_edges: list[Any] | None = None, **kwargs: Any) -> dict[str, dict[str, Any]]:
    ops = OperationGraph(nodes=app.nodes, edges=app.edges)
    return build_identity(app.cg, ops, [endpoint(e) for e in endpoints], extra_edges or [], kwargs.get("memories", []), kwargs.get("reads", []))


def test_a_handler_that_reaches_an_identity_check_says_so(tmp_path: Path) -> None:
    b = Built(graph(tmp_path, {"app.py": APP}))
    auth = b.add("ask", "auth_check", "check_user(user)", failure="raises")
    authz = b.add("ask", "authorize", "is_valid(clean)", failure="returns_false")
    got = identity(b, ["app.py::entry", "app.py::late"])
    assert got["app.py::entry"]["identity"]["identity_source"] == "auth_check"  # entry() calls ask()
    assert got["app.py::entry"]["identity"]["auth_checks"] == [auth] and got["app.py::entry"]["identity"]["authorizations"] == [authz]
    assert got["app.py::entry"]["identity"]["auth_checks_in_handler"] == []  # the check is in ask(), not in the handler itself
    assert got["app.py::late"]["identity"]["identity_source"] == "none_seen"


def test_a_guard_or_an_injected_parameter_without_an_identity_check_is_dependency_only(tmp_path: Path) -> None:
    b = Built(graph(tmp_path, {"app.py": APP}))
    guard = edge("app.py::late", "app.py::ignored", EdgeType.GUARDED_BY)
    got = identity(b, ["app.py::late"], [guard])
    assert got["app.py::late"]["identity"] == {
        "identity_source": "dependency_only", "guards": ["app.py::ignored"], "injected_params": [], "auth_checks": [], "authorizations": [], "auth_checks_in_handler": [],
    }  # fmt: skip


def test_a_check_inside_a_guard_counts(tmp_path: Path) -> None:
    b = Built(graph(tmp_path, {"app.py": APP}))
    auth = b.add("ask", "auth_check", "check_user(user)", failure="raises")
    got = identity(b, ["app.py::late"], [edge("app.py::late", "app.py::ask", EdgeType.GUARDED_BY)])
    assert got["app.py::late"]["identity"]["identity_source"] == "auth_check" and got["app.py::late"]["identity"]["auth_checks"] == [auth]


# ----------------------------------------------------------------- store accesses and credentials


def read(name: str, file: str = "app.py", line: int = 1) -> EnvRead:
    return EnvRead(name=name, file=file, start_line=line, end_line=line, start_byte=0, end_byte=1, how="getenv", when_missing="raises")


def test_store_accesses_are_read_from_the_code_at_the_call(tmp_path: Path) -> None:
    src = "def a(db, uid):\n    return db.fetch('SELECT * FROM t WHERE user_id = $1', uid)\n\n\ndef b(db):\n    return db.fetch('SELECT * FROM t')\n"
    b = Built(graph(tmp_path, {"app.py": src}))
    b.src = src.encode()
    one, two = b.add("a", "db_read", "db.fetch('SELECT * FROM t WHERE user_id = $1', uid)"), b.add("b", "db_read", "db.fetch('SELECT * FROM t')")
    got = identity(b, [])
    assert got[one]["tenancy"]["status"] == "identity_filtered" and got[two]["tenancy"]["status"] == "no_filter_seen"


def test_an_outbound_call_with_a_secret_key_in_scope_uses_a_service_credential(tmp_path: Path) -> None:
    b = Built(graph(tmp_path, {"app.py": APP}))
    own, other, module = b.add("ask", "llm_call", "client.chat(clean)"), b.add("late", "llm_call", "client.chat(x)"), b.add("lenient", "http_request", "client.chat(x)")
    reads = [read("OPENAI_API_KEY", line=2), read("PORT", line=13)]  # line 2 is inside ask(); PORT is not secret-like
    got = identity(b, [], reads=reads)
    assert got[own]["credential"] == {"scope": "service", "env": ["OPENAI_API_KEY"]}
    assert got[other]["credential"] == {"scope": "none_seen", "env": []}  # late() reads only PORT
    assert got[module]["credential"]["scope"] == "none_seen" or got[module]["credential"]["env"] == []
    top = identity(b, [], reads=[read("SERVICE_TOKEN", line=1000)])  # beyond every function: the file's top-level code, which makes the client
    assert top[own]["credential"] == {"scope": "service", "env": ["SERVICE_TOKEN"]} and top[other]["credential"]["scope"] == "service"


def memory(accesses_read: list[str], accesses_written: list[str]) -> Node:
    attrs: dict[str, JsonValue] = {"read_by": list[JsonValue](accesses_read), "written_by": list[JsonValue](accesses_written)}
    return Node(id="memory:x/notes", type=NodeType.MEMORY, name="notes", confidence=1.0, evidence=edge("a", "b").evidence, resolved_by=edge("a", "b").resolved_by, attrs=attrs)


def test_memory_is_keyed_by_identity_all_some_none_or_unknown(tmp_path: Path) -> None:
    src = "def a(db, uid):\n    return db.fetch('SELECT * FROM t WHERE user_id = $1', uid)\n\n\ndef b(db):\n    return db.fetch('SELECT * FROM t')\n"
    b = Built(graph(tmp_path, {"app.py": src}))
    b.src = src.encode()
    keyed, open_ = b.add("a", "db_read", "db.fetch('SELECT * FROM t WHERE user_id = $1', uid)"), b.add("b", "db_read", "db.fetch('SELECT * FROM t')")
    for reads, writes, expected in (([keyed], [keyed], "all"), ([keyed], [open_], "some"), ([open_], [open_], "none"), (["nowhere"], [], "unknown")):
        got = identity(b, [], memories=[memory(reads, writes)])
        assert got["memory:x/notes"]["tenancy"]["keyed_by_identity"] == expected, (reads, writes)


# ----------------------------------------------------------------------------------------- fixtures


def attrs_of(store: SqliteGraphStore, node_id: str) -> dict[str, Any]:
    node = store.get_node(node_id)
    assert node is not None, node_id
    return cast(dict[str, Any], node.attrs)


def test_the_typescript_app_never_keys_its_notes_by_user(ts: tuple[L1Result, SqliteGraphStore]) -> None:  # noqa: F811
    _, store = ts
    assert attrs_of(store, "lib/notes.ts::listNotes#db_read:from.select")["tenancy"]["status"] == "no_filter_seen"
    assert attrs_of(store, "lib/notes.ts::saveNote#db_write:from.insert")["tenancy"]["status"] == "no_filter_seen"
    memory = attrs_of(store, "memory:npm:@supabase/supabase-js/notes")
    assert memory["tenancy"]["keyed_by_identity"] == "none"
    assert attrs_of(store, STREAM)["harness"]["memory"][0]["keyed_by_identity"] == "none"
    assert attrs_of(store, "app/api/chat/route.ts::POST")["identity"]["identity_source"] == "none_seen"
    assert attrs_of(store, STREAM)["credential"] == {"scope": "none_seen", "env": []}


def test_the_python_routes_have_guards_but_no_identity_check_and_the_history_is_filtered_by_conversation(py: tuple[L1Result, SqliteGraphStore]) -> None:  # noqa: F811
    _, store = py
    chat = attrs_of(store, "app/api.py::chat")
    assert chat["identity"]["identity_source"] == "dependency_only" and chat["identity"]["injected_params"] == ["user"]
    assert chat["identity"]["guards"] == ["app/api.py::get_current_user", "app/api.py::require_api_key"]
    assert attrs_of(store, "app/history.py::load_history#db_read:Connection.fetch")["tenancy"]["status"] == "filtered_other"
    assert attrs_of(store, "memory:pypi:asyncpg/messages")["tenancy"]["keyed_by_identity"] == "none"


def test_merging_keeps_what_the_node_already_had(py: tuple[L1Result, SqliteGraphStore]) -> None:  # noqa: F811
    _, store = py
    chat = attrs_of(store, "app/api.py::chat")
    assert "qualname" in chat and "control_flow" in chat and "identity" in chat
    load = attrs_of(store, "app/history.py::load_history#db_read:Connection.fetch")
    assert load["operation"] == "db_read" and "tenancy" in load and "arguments" in load
