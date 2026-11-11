from pathlib import Path

from tests.test_inventory import make_repo
from vibesecure.graph.sqlite_store import SqliteGraphStore
from vibesecure.l0.coverage import list_files
from vibesecure.l1.endpoints import file_routes, find_endpoints
from vibesecure.l1.inventory import build_inventory
from vibesecure.l1.link import link_endpoints
from vibesecure.schema.graph import EdgeType, NodeType

FASTAPI = '''from fastapi import APIRouter, FastAPI

router = APIRouter()
app = FastAPI()


@router.get("/health")
def health():
    return {}


@router.post(
    "/chat",
    response_model=dict,
)
async def chat(body):
    return body


@app.route("/legacy", methods=["POST", "PUT"])
def legacy():
    return 1


@router.get("/conversations/{conversation_id}")
async def get_conversation(conversation_id):
    return conversation_id


def not_a_route():
    return router.get_something("/x")


@router.get(dynamic_path)
def dynamic():
    return 1
'''

EXPRESS = '''const express = require("express");
const app = express();

function listUsers(req, res) { res.send("ok"); }

app.get("/users", listUsers);
app.post("/users", (req, res) => res.send("created"));
app.use("/static", express.static("public"));
'''


def endpoints(tmp_path: Path, files: dict[str, str]):  # type: ignore[no-untyped-def]
    root = make_repo(tmp_path, files)
    inv = build_inventory(root, list_files(root))
    sources = {f: (root / f).read_bytes() for f in files}
    return find_endpoints(sources, inv)


def test_fastapi_routes_methods_paths_and_handlers(tmp_path: Path) -> None:
    eps = endpoints(tmp_path, {"api.py": FASTAPI})
    got = [(e.method, e.path, e.handler) for e in eps]
    assert ("GET", "/health", "health") in got
    assert ("POST", "/chat", "chat") in got  # decorator split over several lines
    assert ("POST", "/legacy", "legacy") in got and ("PUT", "/legacy", "legacy") in got  # methods=[...]
    assert ("GET", "/conversations/{conversation_id}", "get_conversation") in got
    assert len(eps) == 5  # a method that merely starts like a verb, or a non-literal path, is not a route


def test_express_routes_with_named_and_inline_handlers(tmp_path: Path) -> None:
    eps = endpoints(tmp_path, {"server.js": EXPRESS})
    got = {(e.method, e.path, e.handler) for e in eps}
    assert got == {("GET", "/users", "listUsers"), ("POST", "/users", "<inline>")}  # app.use is middleware


def test_a_request_on_an_imported_client_is_not_a_route(tmp_path: Path) -> None:
    client = 'import httpx\n\nclient = httpx.Client()\n\n\ndef load():\n    return client.get("/users")\n'
    assert endpoints(tmp_path, {"client.py": client}) == []  # the shape (decorating or handing over a handler) is the evidence, not the package


def test_next_files_are_routes_by_where_they_sit() -> None:
    symbols = {"GET": (3, 9, 30, 120), "POST": (11, 20, 130, 300), "helper": (22, 25, 310, 360)}
    got = {(e.method, e.path, e.handler) for e in file_routes("app/api/users/[id]/route.ts", symbols)}
    assert got == {("GET", "/api/users/[id]", "GET"), ("POST", "/api/users/[id]", "POST")}
    assert {e.path for e in file_routes("src/app/(shop)/cart/route.ts", {"GET": (1, 5, 0, 50)})} == {"/cart"}  # route groups are not part of the address
    assert file_routes("app/cart/page.tsx", {"default": (1, 5, 0, 50)}) == []  # a page is a screen, not a route
    assert file_routes("lib/util.ts", symbols) == []


def test_endpoints_are_linked_to_their_handlers(tmp_path: Path) -> None:
    eps = endpoints(tmp_path, {"api.py": FASTAPI})
    store = SqliteGraphStore()
    assert link_endpoints(store, eps) == 5
    node = store.get_node("api.py::endpoint:GET /health")
    assert node is not None and node.type == NodeType.ENDPOINT and node.evidence.start_line == 7
    edges = [e for e in store.edges(EdgeType.INVOKES) if e.source == "api.py::endpoint:GET /health"]
    assert [e.target for e in edges] == ["api.py::health"]
    assert store.get_node("api.py::health").type == NodeType.HANDLER  # type: ignore[union-attr]
