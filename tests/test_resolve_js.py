"""TypeScript/JavaScript call graph (tree-sitter baseline) on a Next.js + Supabase + AI SDK app."""

from pathlib import Path

import pytest

from vibesecure.l0.coverage import list_files
from vibesecure.l1.inventory import build_inventory
from vibesecure.l1.resolve import CodeGraph, build_code_graph
from vibesecure.l1.resolve.js import read_aliases

FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "nextjs-supabase-ai"


@pytest.fixture(scope="module")
def graph(tmp_path_factory: pytest.TempPathFactory) -> CodeGraph:
    files = list_files(FIXTURE)
    return build_code_graph(FIXTURE, files, build_inventory(FIXTURE, files), tmp_path_factory.mktemp("w"))


def pairs(cg: CodeGraph) -> set[tuple[str, str, str]]:
    return {(e.caller, e.callee, e.kind) for e in cg.edges}


def externals(cg: CodeGraph) -> dict[tuple[str, str], tuple[str | None, bool, tuple[str, ...]]]:
    return {(x.caller, x.symbol): (x.package, x.derived, x.function_args) for x in cg.externals}


@pytest.mark.parametrize(
    ("caller", "callee", "kind"),
    [
        ("app/api/chat/route.ts::POST", "lib/notes.ts::listNotes", "call"),  # through the @/ alias
        ("app/api/chat/route.ts::POST", "lib/cache.ts::get", "call"),  # namespace import: cache.get
        ("app/api/chat/route.ts::POST", "lib/format.ts::Formatter", "constructor"),
        ("app/api/chat/route.ts::POST", "lib/format.ts::Formatter.format", "call"),  # on `new Formatter()`
        ("lib/format.ts::Formatter.format", "lib/format.ts::Formatter.clean", "call"),  # this.clean()
        ("lib/tools.ts::tools.saveNote.execute", "lib/notes.ts::saveNote", "call"),  # relative import
        ("app/actions.ts::addNote", "lib/notes.ts::saveNote", "call"),
    ],
)
def test_repo_calls(graph: CodeGraph, caller: str, callee: str, kind: str) -> None:
    assert (caller, callee, kind) in pairs(graph)


def test_same_name_in_another_file_is_not_linked(graph: CodeGraph) -> None:
    assert not {p for p in pairs(graph) if p[1] == "lib/format.ts::get"}


def test_supabase_calls_go_through_the_instance_made_in_another_file(graph: CodeGraph) -> None:
    ext = externals(graph)
    package, derived, _ = ext[("lib/notes.ts::listNotes", "@supabase/supabase-js.createClient().from().select().eq")]
    assert package == "npm:@supabase/supabase-js" and derived
    assert ("lib/notes.ts::saveNote", "@supabase/supabase-js.createClient().from().insert") in ext
    # the client component queries Supabase from the browser: the call is attributed there too
    assert ("app/notes/page.tsx::NotesPage", "@supabase/supabase-js.createClient().from().select") in ext


def test_the_ai_sdk_tool_and_model_call_carry_the_tool_function(graph: CodeGraph) -> None:
    ext = externals(graph)
    tool = "lib/tools.ts::tools.saveNote.execute"
    assert ext[("lib/tools.ts::<module>", "ai.tool")][2] == (tool,)
    assert ext[("app/api/chat/route.ts::POST", "ai.streamText")][2] == (tool,)  # `streamText({ tools })`
    assert ("app/api/chat/route.ts::POST", "@ai-sdk/openai.openai") in ext


def test_runtime_globals_are_the_standard_library(graph: CodeGraph) -> None:
    ext = externals(graph)
    assert ext[("app/api/chat/route.ts::POST", "JSON.stringify")][0] == "stdlib:js"
    assert any(sym == "Deno.serve" for _, sym in ext)


def test_tool_function_has_a_stable_id(graph: CodeGraph) -> None:
    assert "lib/tools.ts::tools.saveNote.execute" in graph.definitions
    assert graph.stats.js_files == 10 and graph.stats.python_files == 0


def test_tsconfig_paths_with_comments(tmp_path: Path) -> None:
    (tmp_path / "tsconfig.json").write_text('{ // c\n "compilerOptions": { "baseUrl": "src", "paths": { "@app/*": ["app/*"], "@/*": ["./*"] } } }', encoding="utf-8")
    assert read_aliases(tmp_path, ["tsconfig.json"]) == [("@app/", ["src/app"]), ("@/", ["src"])]
