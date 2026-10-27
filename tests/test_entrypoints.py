"""Entry points and their middleware: Express call registration, Next.js and Supabase conventions."""

from pathlib import Path

import pytest

from vibesecure.graph.sqlite_store import SqliteGraphStore
from vibesecure.l0.coverage import list_files
from vibesecure.l1.entrypoints import _url
from vibesecure.l1.pipeline import L1Result, ModelSetup, run_l1
from vibesecure.schema.graph import EdgeType, NodeType

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures"


def scan(name: str, tmp: Path) -> tuple[L1Result, SqliteGraphStore]:
    root, store = FIXTURES / name, SqliteGraphStore()
    l1 = run_l1(root, list_files(root), store, None, models=ModelSetup(None, None, "m", "n", "none"), fetch=None, work_dir=tmp)
    return l1, store


@pytest.fixture(scope="module")
def express(tmp_path_factory: pytest.TempPathFactory) -> tuple[L1Result, SqliteGraphStore]:
    return scan("express-api", tmp_path_factory.mktemp("w"))


def guards(l1: L1Result, route: str) -> list[tuple[str, str]]:
    edges = [g for g in l1.entry.guards if g.type == EdgeType.GUARDED_BY and g.attrs.get("route") == route]
    return [(str(g.attrs["via"]), g.target) for g in sorted(edges, key=lambda g: int(g.attrs["order"]))]  # type: ignore[call-overload]


def test_mounted_routes_get_their_full_path_and_handler(express: tuple[L1Result, SqliteGraphStore]) -> None:
    l1, store = express
    eps = {(e.method, (e.mounted_at or "") + e.path): e for e in l1.endpoints}
    users = eps[("GET", "/api/admin/users")]
    assert users.handler_id == 'src/routes/admin.ts::router.get /users#2'
    node = store.get_node(users.handler_id)
    assert node is not None and node.type == NodeType.HANDLER
    assert ("GET", "/api/public/health") in eps and ("POST", "/api/public/login") in eps


def test_middleware_before_a_route_in_order(express: tuple[L1Result, SqliteGraphStore]) -> None:
    l1, _ = express
    chain = guards(l1, "src/routes/admin.ts::endpoint:GET /users")
    assert chain == [
        ("app.use", "pkg:npm/helmet"),
        ("app.use", "src/server.ts::app.use#0"),  # the inline middleware in server.ts
        ("mounted with", "src/middleware/auth.ts::authenticate"),
        ("router.use", "src/middleware/auth.ts::audit"),
        ("route middleware", "src/middleware/auth.ts::requireRole"),  # a factory: the function that builds it
    ]


def test_a_public_route_has_only_global_middleware(express: tuple[L1Result, SqliteGraphStore]) -> None:
    l1, _ = express
    chain = guards(l1, "src/routes/public.ts::endpoint:GET /health")
    assert ("mounted with", "src/middleware/auth.ts::authenticate") not in chain
    assert ("router.use", "src/middleware/auth.ts::audit") not in chain  # added after the route
    assert [v for v, _ in chain] == ["app.use", "app.use"]


def test_a_rate_limiter_from_a_package_is_recorded(express: tuple[L1Result, SqliteGraphStore]) -> None:
    l1, _ = express
    chain = guards(l1, "src/routes/public.ts::endpoint:POST /login")
    assert ("route middleware", "pkg:npm/express-rate-limit") in chain


def test_next_and_supabase_routes_come_from_file_layout(tmp_path: Path) -> None:
    l1, store = scan("nextjs-supabase-ai", tmp_path)
    assert l1.entry.conventions == ["nextjs", "supabase-functions"]
    eps = {(e.method, e.path): e for e in l1.endpoints}
    assert eps[("POST", "/api/chat")].handler_id == "app/api/chat/route.ts::POST"
    assert eps[("POST", "action:addNote")].convention == "server_action"
    assert eps[("ANY", "/functions/v1/summarize")].handler_id == "supabase/functions/summarize/index.ts::<module>"
    mw = store.get_node("middleware.ts::<middleware>")
    assert mw is not None and mw.type == NodeType.MIDDLEWARE
    guarded = {g.source for g in l1.entry.guards if g.type == EdgeType.GUARDED_BY}
    assert "app/api/chat/route.ts::POST" in guarded
    assert "supabase/functions/summarize/index.ts::<module>" not in guarded  # Next middleware does not run there


def test_conventions_need_their_framework(express: tuple[L1Result, SqliteGraphStore]) -> None:
    assert express[0].entry.conventions == []


@pytest.mark.parametrize(
    ("file", "path_from", "file_segment", "url"),
    [
        ("app/api/chat/route.ts", "app", False, "/api/chat"),
        ("src/app/(shop)/items/[id]/route.ts", "app", False, "/items/:id"),
        ("app/docs/[...slug]/route.ts", "app", False, "/docs/:slug*"),
        ("app/@modal/route.ts", "app", False, "/"),
        ("pages/api/users/[id].ts", "pages", True, "/api/users/:id"),
        ("pages/api/index.ts", "pages", True, "/api"),
    ],
)
def test_urls_from_file_layout(file: str, path_from: str, file_segment: bool, url: str) -> None:
    assert _url(file, path_from, file_segment) == url
