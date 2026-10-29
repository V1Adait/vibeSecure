"""D3 option B: unresolved calls are resolved only where an entry point can reach them (recorded answers only)."""

import re
import shutil
from pathlib import Path
from typing import Any

import pytest

from tests.test_classify import Scripted
from tests.test_residue import FIXTURE, answer
from vibesecure.l0.coverage import list_files
from vibesecure.l1.endpoints import EndpointDef
from vibesecure.l1.harness.agents import AgentContext
from vibesecure.l1.inventory import build_inventory
from vibesecure.l1.resolve import CodeGraph, build_code_graph
from vibesecure.l1.residue import resolve_gaps
from vibesecure.l1.resolvers.onpath import entry_functions, find_on_path
from vibesecure.model.budget import Budget

RUN = "app/runner.py::run"


def endpoint(handler_id: str, file: str = "app/runner.py") -> EndpointDef:
    return EndpointDef(file=file, method="GET", path="/x", handler=handler_id.split("::")[-1], package="pypi:fastapi",
                       start_line=1, end_line=1, start_byte=0, end_byte=1, handler_id=handler_id)  # fmt: skip


def graph(root: Path, tmp: Path) -> CodeGraph:
    files = list_files(root)
    cg = build_code_graph(root, files, build_inventory(root, files), tmp / "work")
    assert cg is not None
    return cg


@pytest.fixture(scope="module")
def dispatch_graph(tmp_path_factory: pytest.TempPathFactory) -> tuple[Path, Path]:
    tmp = tmp_path_factory.mktemp("dd")
    root = tmp / "repo"
    shutil.copytree(FIXTURE, root)
    (root / "app" / "routes.py").write_text("from app import runner\n\n\ndef serve(name):\n    return runner.run(name, 'x')\n\n\ndef unrelated():\n    return 1\n")
    return root, tmp


def resolve(root: Path, tmp: Path, endpoints: list[EndpointDef], decide: Any = answer) -> tuple[Any, Scripted]:
    adapter = Scripted(decide)
    ctx = AgentContext(root=root, adapter=adapter, budget=Budget(), model="test/model")
    return resolve_gaps(graph(root, tmp), ctx, endpoints), adapter


def test_a_call_an_entry_point_reaches_is_asked_about(dispatch_graph: tuple[Path, Path]) -> None:
    root, tmp = dispatch_graph
    res, adapter = resolve(root, tmp, [endpoint("app/routes.py::serve", "app/routes.py")])
    assert res.dispatch.off_path == 0 and res.dispatch.asked >= 1 and res.dispatch.resolved >= 1
    assert any(r.kind == "resolve-dispatch" for r in adapter.requests)


def test_a_call_no_entry_point_reaches_is_not_asked_and_is_counted(dispatch_graph: tuple[Path, Path]) -> None:
    root, tmp = dispatch_graph
    res, adapter = resolve(root, tmp, [endpoint("app/routes.py::unrelated", "app/routes.py")])
    assert res.dispatch.asked == 0 and res.dispatch.off_path == 1
    assert not any(r.kind == "resolve-dispatch" for r in adapter.requests)
    assert "1 in code no entry point reaches" in res.summary()


def test_with_no_entry_point_known_every_function_counts(dispatch_graph: tuple[Path, Path]) -> None:
    root, tmp = dispatch_graph
    res, _ = resolve(root, tmp, [])
    assert res.on_path.relevant is None and res.dispatch.off_path == 0 and res.dispatch.asked >= 1


def test_reach_has_no_depth_limit_and_follows_functions_handed_to_a_library(tmp_path: Path) -> None:
    chain = "".join(f"def f{i}(x):\n    return f{i + 1}(x)\n\n\n" for i in range(12))
    root = tmp_path / "repo"
    root.mkdir()
    (root / "app.py").write_text(
        "import threading\n\n\n" + chain + "def f12(x):\n    return x\n\n\ndef orphan(x):\n    return x\n\n\n"
        "def cb():\n    return f0(1)\n\n\ndef start():\n    threading.Thread(target=cb).start()\n"
    )
    cg = graph(root, tmp_path)
    assert "app.py::cb" in entry_functions(cg, [])  # handed to a library
    path = find_on_path(cg, [])
    assert path.relevant is not None and "app.py::f12" in path.relevant  # twelve calls deep
    assert "app.py::orphan" not in path.relevant
    assert path.includes("app.py::f0") and not path.includes("app.py::orphan")


def test_the_top_level_code_of_a_file_that_serves_routes_counts(dispatch_graph: tuple[Path, Path]) -> None:
    root, tmp = dispatch_graph
    cg = graph(root, tmp)
    assert "app/routes.py::<module>" in entry_functions(cg, [endpoint("app/routes.py::serve", "app/routes.py")])


def test_the_summary_still_says_nothing_was_sent_when_there_was_nothing_to_send() -> None:
    from vibesecure.l1.residue import ResidueResult

    assert ResidueResult().summary() == "nothing sent to a model"
    assert re.search(r"calls placed 0 -> 0 of 0", ResidueResult().placement())
