"""Where TS/JS code runs: browser entry points, server entry points, and the imports between them."""

import json
from pathlib import Path

import pytest

from vibesecure.graph.sqlite_store import SqliteGraphStore
from vibesecure.l0.coverage import list_files
from vibesecure.l1.pipeline import L1Result, ModelSetup, run_l1
from vibesecure.l1.sides import _local

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures"


def scan(root: Path, tmp: Path) -> tuple[L1Result, SqliteGraphStore]:
    store = SqliteGraphStore()
    l1 = run_l1(root, list_files(root), store, None, models=ModelSetup(None, None, "m", "n", "none"), fetch=None, work_dir=tmp)
    return l1, store


@pytest.fixture(scope="module")
def nextjs(tmp_path_factory: pytest.TempPathFactory) -> tuple[L1Result, SqliteGraphStore]:
    return scan(FIXTURES / "nextjs-supabase-ai", tmp_path_factory.mktemp("w"))


@pytest.fixture(scope="module")
def sides(tmp_path_factory: pytest.TempPathFactory) -> tuple[L1Result, SqliteGraphStore]:
    return scan(FIXTURES / "browser-sides", tmp_path_factory.mktemp("w"))


def test_next_client_page_runs_in_the_browser_and_shared_client_on_both(nextjs: tuple[L1Result, SqliteGraphStore]) -> None:
    s = nextjs[0].sides
    assert s.side("app/notes/page.tsx") == "browser"
    assert s.side("lib/supabase.ts") == "both"  # imported by the client page and by server code
    assert s.side("app/api/chat/route.ts") == "server" and s.side("app/actions.ts") == "server"
    assert s.side("lib/notes.ts") == "server"
    assert s.files["lib/supabase.ts"].browser_reason == "imported by app/notes/page.tsx"


def test_the_supabase_query_in_a_client_page_is_a_browser_call(nextjs: tuple[L1Result, SqliteGraphStore]) -> None:
    l1, store = nextjs
    calls = {(c.caller, c.symbol) for c in l1.sides.browser_calls}
    assert ("app/notes/page.tsx::NotesPage", "@supabase/supabase-js.createClient().from") in calls
    assert not any(c.file == "lib/notes.ts" for c in l1.sides.browser_calls)  # the same query on the server is not
    node = store.get_node("app/notes/page.tsx::NotesPage")
    assert node is not None and node.attrs["side"] == "browser" and node.attrs["side_reason"] == '"use client"'
    server = store.get_node("lib/notes.ts::listNotes")
    assert server is not None and server.attrs["side"] == "server"


def test_public_env_vars_read_by_browser_code_are_in_the_bundle(nextjs: tuple[L1Result, SqliteGraphStore]) -> None:
    _, store = nextjs
    key = store.get_node("env:NEXT_PUBLIC_SUPABASE_ANON_KEY")
    assert key is not None and key.attrs["exposed_to_browser"] is True
    assert key.attrs["public_prefix"] == "NEXT_PUBLIC_" and key.attrs["browser_read_in"] == ["lib/supabase.ts"]


def test_vite_page_scripts_and_their_imports_run_in_the_browser(sides: tuple[L1Result, SqliteGraphStore]) -> None:
    s = sides[0].sides
    assert s.files["web/src/main.tsx"].browser_reason == "script of web/index.html"
    assert s.side("web/src/db.ts") == "browser"
    assert "web/src/unused.ts" in s.unknown  # nothing loads it: no side is guessed
    assert any(c.file == "web/src/main.tsx" and c.symbol.endswith(".from") for c in s.browser_calls)


def test_static_site_and_extension_scripts_run_in_the_browser(sides: tuple[L1Result, SqliteGraphStore]) -> None:
    s = sides[0].sides
    assert s.files["server/public/js/app.js"].browser_reason == "script of server/public/index.html"  # `/js/app.js` from public/
    assert s.files["extension/bg.js"].browser_reason == "extension background"
    assert s.files["extension/content.js"].browser_reason == "extension content script"
    assert s.files["extension/popup.js"].browser_reason == "script of extension/popup.html"


def test_server_code_and_server_only_env_vars(sides: tuple[L1Result, SqliteGraphStore]) -> None:
    l1, store = sides
    assert l1.sides.side("server/index.js") == "server" and l1.sides.side("server/audit.js") == "server"
    token = store.get_node("env:VITE_SERVER_ONLY_TOKEN")  # public by name, but only the server reads it
    assert token is not None and token.attrs["public_prefix"] == "VITE_" and token.attrs["exposed_to_browser"] is False


def test_a_server_action_imported_by_client_code_stays_on_the_server(tmp_path: Path) -> None:
    root = tmp_path / "repo"
    (root / "app").mkdir(parents=True)
    (root / "package.json").write_text(json.dumps({"dependencies": {"next": "15.0.0"}}), encoding="utf-8")
    (root / "app" / "form.tsx").write_text('"use client";\nimport { save } from "./actions";\nexport function Form() { return save; }\n', encoding="utf-8")
    (root / "app" / "actions.ts").write_text('"use server";\nimport { write } from "./db";\nexport async function save() { return write(); }\n', encoding="utf-8")
    (root / "app" / "db.ts").write_text("export function write() { return 1; }\n", encoding="utf-8")
    (root / "lib.ts").write_text('import "server-only";\nexport const secret = 1;\n', encoding="utf-8")
    (root / "app" / "page.tsx").write_text('import { secret } from "../lib";\nexport default function Page() { return secret; }\n', encoding="utf-8")
    l1, _ = scan(root, tmp_path / "w")
    s = l1.sides
    assert s.side("app/form.tsx") == "browser"
    assert s.side("app/actions.ts") == "server" and s.side("app/db.ts") == "server"  # the browser gets a stub
    assert s.side("app/page.tsx") == "server"  # a server component by default
    assert s.files["lib.ts"].server_reason == 'imports "server-only"'


def test_script_references_resolve_like_a_web_server() -> None:
    files = {"public/js/app.js", "web/src/main.tsx", "web/vendor.js"}
    assert _local("public/index.html", "/js/app.js", files) == "public/js/app.js"
    assert _local("web/index.html", "/src/main.tsx?v=2", files) == "web/src/main.tsx"
    assert _local("web/pages/a.html", "../vendor.js", files) == "web/vendor.js"
    assert _local("web/index.html", "https://cdn.example.com/x.js", files) is None
    assert _local("index.html", "../../etc/passwd", files) is None  # never outside the repo
