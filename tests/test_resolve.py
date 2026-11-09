"""Call graph: mypy-backed resolution, the in-house value search, the baseline, and failure modes.

These run the real mypy worker (a local subprocess, no network): what is tested is the joined
result, not mypy itself.
"""

from pathlib import Path

import pytest

from vibesecure.l0.coverage import list_files
from vibesecure.l1.inventory import build_inventory
from vibesecure.l1.resolve import CodeGraph, build_code_graph
from vibesecure.l1.resolve.modules import partition, python_modules
from vibesecure.l1.imports import RawImport

FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "agent-callgraph"


def _graph(root: Path, work: Path, **kwargs: object) -> CodeGraph:
    files = list_files(root)
    return build_code_graph(root, files, build_inventory(root, files), work, **kwargs)  # type: ignore[arg-type]


def _edges(cg: CodeGraph) -> set[tuple[str, str, str]]:
    return {(e.caller.removeprefix("app/"), e.callee.removeprefix("app/"), e.kind) for e in cg.edges}


def _pairs(cg: CodeGraph) -> set[tuple[str, str]]:
    return {(a, b) for a, b, _ in _edges(cg)}


@pytest.fixture(scope="module")
def fixture_graph(tmp_path_factory: pytest.TempPathFactory) -> CodeGraph:
    return _graph(FIXTURE, tmp_path_factory.mktemp("work"))


# ------------------------------------------------------------------------- what must be found


@pytest.mark.parametrize(
    ("caller", "callee", "kind"),
    [
        ("api.py::chat", "service.py::begin_turn", "call"),  # module attribute
        ("service.py::stream_turn", "agent/runtime.py::AgentRuntime.generator", "call"),  # union-typed parameter
        ("pipeline.py::run", "agent/runtime.py::AgentRuntime.generator.generate", "callback"),  # closure passed in
        ("agent/runtime.py::AgentRuntime.generator.generate", "agent/loop.py::run_agent", "call"),
        ("agent/loop.py::handle_call", "agent/tools.py::Registry.get", "call"),  # dataclass field type
        ("agent/loop.py::handle_call", "agent/tools_impl.py::confirm_first", "field"),  # spec.gate(...)
        ("agent/tools.py::run_tool", "agent/tools_impl.py::search", "field"),  # spec.run(...)
        ("agent/tools.py::run_tool", "agent/tools_impl.py::delete_row", "field"),
        ("api.py::confirm_action", "agent/actions.py::ActionDesk.confirm", "call"),  # on a return value
        ("api.py::search", "indexer.py::Indexer.hybrid_search", "call"),  # Depends alias
        ("embedder.py::vector_search", "embedder.py::Embedder.embed", "call"),  # Protocol method
        ("embedder.py::vector_search", "embedder.py::HashEmbedder.embed", "implementation"),
        ("parsers.py::parse", "parsers.py::parse_txt", "container"),  # PARSERS[kind](...)
        ("parsers.py::parse", "parsers.py::parse_md", "container"),
        ("plugins.py::fire", "plugins.py::nightly_cleanup", "container"),  # filled by a decorator
        ("agent/runtime.py::AgentRuntime.__init__", "agent/actions.py::ActionDesk", "constructor"),
        ("traps.py::use_cache", "traps.py::Cache.get", "call"),
    ],
)
def test_edges_found(fixture_graph: CodeGraph, caller: str, callee: str, kind: str) -> None:
    assert (caller, callee, kind) in _edges(fixture_graph)


@pytest.mark.parametrize(
    ("caller", "callee"),
    [
        ("api.py::search", "agent/tools.py::Registry.get"),  # same method name, unrelated
        ("api.py::search", "store.py::QdrantStore.get"),
        ("traps.py::use_cache", "agent/tools.py::Registry.get"),
        ("traps.py::untyped", "traps.py::Cache.get"),  # untyped parameter: nothing is guessed
        ("traps.py::untyped", "agent/tools.py::Registry.get"),
        ("agent/actions.py::ActionDesk.cancel", "agent/tools.py::run_tool"),  # cancelling never runs a tool
        ("service.py::stream_turn", "agent/loop.py::run_agent"),  # goes through pipeline.run
    ],
)
def test_traps_not_linked(fixture_graph: CodeGraph, caller: str, callee: str) -> None:
    assert (caller, callee) not in _pairs(fixture_graph)


def test_health_makes_no_calls(fixture_graph: CodeGraph) -> None:
    assert not [e for e in fixture_graph.edges if e.caller == "app/api.py::health"]


def test_calls_into_packages_are_attributed(fixture_graph: CodeGraph) -> None:
    ext = {(x.caller.removeprefix("app/"), x.package, x.symbol) for x in fixture_graph.externals}
    assert ("agent/loop.py::run_agent", "pypi:langchain-core", "langchain_core.language_models.BaseChatModel.bind_tools") in ext
    # `llm = deps.llm.bind_tools(...)` then `llm.astream(...)`: made from the import
    astream = [x for x in fixture_graph.externals if x.symbol.endswith("BaseChatModel.astream")]
    assert astream and astream[0].derived
    assert ("store.py::QdrantStore.search_dense", "pypi:qdrant-client", "qdrant_client.AsyncQdrantClient.query_points") in ext
    # through the alias `Db = asyncpg.Connection | asyncpg.Pool`
    assert ("db.py::load", "pypi:asyncpg", "asyncpg.Connection.fetchrow") in ext


def test_route_decorators_carry_their_handler(fixture_graph: CodeGraph) -> None:
    routes = {x.function_args for x in fixture_graph.externals if x.via == "decorator" and x.package == "pypi:fastapi"}
    assert ("app/api.py::chat",) in routes
    assert ("app/api.py::health",) in routes
    deps = {x.function_args for x in fixture_graph.externals if x.symbol == "fastapi.Depends" and x.function_args}
    assert ("app/deps.py::get_indexer",) in deps and ("app/api.py::get_current_user",) in deps


def test_every_edge_says_how_it_was_found(fixture_graph: CodeGraph) -> None:
    for e in fixture_graph.edges:
        assert e.method in ("types", "flow", "names")
        assert 0 < e.confidence <= 1
        assert "::" in e.caller and "::" in e.callee
        assert e.start_byte < e.end_byte


# ------------------------------------------------------------------------- failure modes


def test_syntax_error_file_falls_back_to_names(fixture_graph: CodeGraph) -> None:
    assert "syntax error" in fixture_graph.stats.excluded["app/broken.py"]
    hits = [e for e in fixture_graph.edges if e.caller == "app/broken.py::still_mapped"]
    assert [(e.callee, e.method) for e in hits] == [("app/parsers.py::parse_md", "names")]


def test_inline_mypy_comment_does_not_switch_analysis_off(fixture_graph: CodeGraph) -> None:
    hits = [e for e in fixture_graph.edges if e.caller == "app/inline_config.py::run_inline"]
    assert [(e.callee, e.method) for e in hits] == [("app/parsers.py::parse", "types")]


def test_worker_never_writes_into_the_repo(fixture_graph: CodeGraph) -> None:
    assert not list(FIXTURE.rglob(".mypy_cache"))
    assert not list(FIXTURE.rglob("*.json"))


def test_worker_timeout_keeps_the_name_baseline(tmp_path: Path) -> None:
    cg = _graph(FIXTURE, tmp_path, timeout=0.01)
    assert cg.stats.failures and cg.stats.typed_files == 0
    assert ("api.py::chat", "service.py::begin_turn") in _pairs(cg)
    assert ("api.py::search", "agent/tools.py::Registry.get") not in _pairs(cg)


def test_without_types_traps_stay_unlinked(tmp_path: Path) -> None:
    cg = _graph(FIXTURE, tmp_path, use_types=False)
    pairs = _pairs(cg)
    assert ("parsers.py::parse", "parsers.py::parse_txt") in pairs  # the value search works on syntax too
    assert ("traps.py::untyped", "traps.py::Cache.get") not in pairs
    assert ("api.py::search", "store.py::QdrantStore.get") not in pairs


def test_a_file_shadowing_the_standard_library_is_dropped_not_fatal(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "typing.py").write_text("x = 1\n", encoding="utf-8")
    (repo / "main.py").write_text("def a() -> int:\n    return b()\n\n\ndef b() -> int:\n    return 1\n", encoding="utf-8")
    cg = _graph(repo, tmp_path / "work")
    assert ("main.py::a", "main.py::b") in _pairs(cg)
    assert all(e.method in ("types", "names") for e in cg.edges)


def test_two_apps_with_the_same_package_name(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    for app in ("one", "two"):
        pkg = repo / app / "app"
        pkg.mkdir(parents=True)
        (pkg / "__init__.py").write_text("", encoding="utf-8")
        (pkg / "lib.py").write_text(f"def helper_{app}() -> str:\n    return '{app}'\n", encoding="utf-8")
        (pkg / "main.py").write_text(f"from app.lib import helper_{app}\n\n\ndef run() -> str:\n    return helper_{app}()\n", encoding="utf-8")
    cg = _graph(repo, tmp_path / "work")
    pairs = {(a, b) for a, b, _ in {(e.caller, e.callee, e.kind) for e in cg.edges}}
    assert ("one/app/main.py::run", "one/app/lib.py::helper_one") in pairs
    assert ("two/app/main.py::run", "two/app/lib.py::helper_two") in pairs
    assert cg.stats.typed_files == 6


def test_a_module_beside_a_package_of_the_same_name(tmp_path: Path) -> None:
    # Tessera has scratch.py next to scratch/__init__.py: one must not stop the analysis of all.
    repo = tmp_path / "repo"
    (repo / "scratch").mkdir(parents=True)
    (repo / "scratch.py").write_text("def loose() -> int:\n    return 1\n", encoding="utf-8")
    (repo / "scratch" / "__init__.py").write_text("def packaged() -> int:\n    return 2\n", encoding="utf-8")
    (repo / "main.py").write_text("def a() -> int:\n    return b()\n\n\ndef b() -> int:\n    return 1\n", encoding="utf-8")
    cg = _graph(repo, tmp_path / "work")
    assert cg.stats.typed_files == 3 and not cg.stats.failures
    assert [(e.caller, e.callee, e.method) for e in cg.edges] == [("main.py::a", "main.py::b", "types")]


def test_scripts_nobody_imports_share_one_build() -> None:
    files = ["eval/a/run_eval.py", "eval/b/run_eval.py", "eval/c/run_eval.py", "app/core.py"]
    names = python_modules(files, [_imp("app.core", "x")])
    assert len(set(names.values())) == 4
    assert len(partition(names)) == 1


def test_imported_duplicates_keep_their_names() -> None:
    files = ["one/app/__init__.py", "one/app/main.py", "two/app/__init__.py", "two/app/main.py"]
    names = python_modules(files, [_imp("app.main", "run")])
    assert names["one/app/main.py"] == names["two/app/main.py"] == "app.main"


def test_partition_separates_a_module_and_a_package_with_one_name() -> None:
    builds = partition({"scratch.py": "scratch", "scratch/__init__.py": "scratch", "main.py": "main"})
    assert sorted(len(b) for b in builds) == [1, 2]


def test_ids_do_not_move_when_lines_are_added(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    body = "def a() -> int:\n    return b()\n\n\ndef b() -> int:\n    return 1\n"
    (repo / "m.py").write_text(body, encoding="utf-8")
    before = _pairs(_graph(repo, tmp_path / "w1"))
    (repo / "m.py").write_text("# a comment\n\n\n" + body, encoding="utf-8")
    after = _pairs(_graph(repo, tmp_path / "w2"))
    assert before == after == {("m.py::a", "m.py::b")}


# ------------------------------------------------------------------------- module names


def _imp(spec: str, name: str | None = None) -> RawImport:
    return RawImport(file="x.py", language="python", specifier=spec, local_name=name or spec, imported_name=name,
                     form="member" if name else "module", start_line=1, end_line=1, start_byte=0, end_byte=1)  # fmt: skip


def test_src_layout_without_init_files() -> None:
    files = ["src/pkg/core.py", "src/pkg/api.py", "scripts/run-me.py"]
    names = python_modules(files, [_imp("pkg.core", "helper")])
    assert names["src/pkg/core.py"] == "pkg.core"
    assert names["src/pkg/api.py"] == "pkg.api"
    assert names["scripts/run-me.py"].startswith("_vs_script_")


def test_packages_follow_init_files() -> None:
    files = ["backend/__init__.py", "backend/app/__init__.py", "backend/app/x.py"]
    names = python_modules(files, [])
    assert names["backend/app/x.py"] == "backend.app.x"
    assert names["backend/app/__init__.py"] == "backend.app"


def test_partition_keeps_name_collisions_apart() -> None:
    modules = {"one/app/main.py": "app.main", "one/app/__init__.py": "app", "two/app/main.py": "app.main", "two/app/__init__.py": "app"}
    builds = partition(modules)
    assert len(builds) == 2
    for b in builds:
        assert len({modules[f] for f in b}) == len(b)


def test_super_and_constructors_do_not_fan_out_to_subclasses(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "m.py").write_text(
        "class Base:\n    def __init__(self) -> None:\n        self.n = self.name()\n\n    def name(self) -> str:\n        return 'b'\n\n\n"
        "class A(Base):\n    def __init__(self) -> None:\n        super().__init__()\n\n    def name(self) -> str:\n        return 'a'\n\n\n"
        "class B(Base):\n    def __init__(self) -> None:\n        super().__init__()\n",
        encoding="utf-8",
    )
    pairs = _pairs(_graph(repo, tmp_path / "work"))
    assert ("m.py::A.__init__", "m.py::Base.__init__") in pairs
    assert ("m.py::A.__init__", "m.py::B.__init__") not in pairs  # super() names one class
    assert ("m.py::Base.__init__", "m.py::A.name") in pairs  # a hook a subclass replaces does dispatch


def test_a_call_through_a_local_variable_resolves_to_the_class_it_was_made_from(tmp_path: Path) -> None:
    """`ex = Repl(); ex.run(code)`: the method is reached through a variable the function made itself (langchain's LLMMathChain)."""
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "pyrepl.py").write_text("class Repl:\n    def run(self, code: str) -> str:\n        return code\n", encoding="utf-8")
    (repo / "chain.py").write_text(
        "from pyrepl import Repl\n\n\nclass Chain:\n    def process(self, text: str) -> str:\n        ex = Repl()\n        out = ex.run(text)\n        return out\n",
        encoding="utf-8",
    )
    edges = _edges(_graph(repo, tmp_path / "work"))
    assert ("chain.py::Chain.process", "pyrepl.py::Repl.run", "call") in edges
    assert ("chain.py::Chain.process", "pyrepl.py::Repl", "constructor") in edges


def test_dispatch_to_overrides_follows_the_receivers_type_not_the_class_that_defines_the_method(tmp_path: Path) -> None:
    """A call on a `Manager` reaches the overrides in Manager's subclasses; a `Printer` that is a Handler but not a Manager can never be the receiver.
    (langchain: `self.callback_manager.on_text` was linked to every handler class.) A call on a plain `Handler` still reaches both."""
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "m.py").write_text(
        "class Handler:\n    def on_text(self, t: str) -> None:\n        pass\n\n\n"
        "class Manager(Handler):\n    pass\n\n\n"
        "class SharedManager(Manager):\n    def on_text(self, t: str) -> None:\n        pass\n\n\n"
        "class Printer(Handler):\n    def on_text(self, t: str) -> None:\n        pass\n\n\n"
        "class Chain:\n    def __init__(self, manager: Manager, handler: Handler) -> None:\n        self.manager = manager\n        self.handler = handler\n\n"
        "    def via_manager(self) -> None:\n        self.manager.on_text('x')\n\n"
        "    def via_handler(self) -> None:\n        self.handler.on_text('x')\n",
        encoding="utf-8",
    )
    pairs = _pairs(_graph(repo, tmp_path / "work"))
    assert ("m.py::Chain.via_manager", "m.py::Handler.on_text") in pairs  # where the method is defined
    assert ("m.py::Chain.via_manager", "m.py::SharedManager.on_text") in pairs  # a subclass of the receiver's type
    assert ("m.py::Chain.via_manager", "m.py::Printer.on_text") not in pairs  # not a Manager: cannot be the receiver
    assert {("m.py::Chain.via_handler", "m.py::SharedManager.on_text"), ("m.py::Chain.via_handler", "m.py::Printer.on_text")} <= pairs  # a Handler receiver can be either


def test_a_dense_web_of_functions_passing_one_callback_stays_bounded(tmp_path: Path) -> None:
    """14 functions that all pass one callback to each other, and call it. The value search used to restart its
    depth count at every parameter hop and redo every path through the web (guardrails: 186 s, then a stack
    overflow under a debugger). It must finish quickly and still find the callback everywhere."""
    import time

    repo = tmp_path / "repo"
    repo.mkdir()
    n = 14
    lines = ["def handler() -> None:\n    pass\n"]
    for i in range(n):
        calls = "".join(f"    f{j}(cb)\n" for j in range(n) if j != i)
        lines.append(f"def f{i}(cb):\n    cb()\n{calls}")
    lines.append("def main() -> None:\n    f0(handler)\n")
    (repo / "web.py").write_text("\n\n".join(lines), encoding="utf-8")
    start = time.perf_counter()
    pairs = _pairs(_graph(repo, tmp_path / "work"))
    assert time.perf_counter() - start < 60
    assert ("web.py::f0", "web.py::handler") in pairs
    assert ("web.py::f13", "web.py::handler") in pairs  # reached through other functions' parameters
