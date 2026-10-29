"""Unresolved calls that block a path a check is examining become pending resolve_call items (D3, option A)."""

import shutil
from pathlib import Path
from typing import Any

from tests.test_l2_checks import G, route, spec as check_spec
from tests.test_l2_engine import FIXTURES
from vibesecure.graph.sqlite_store import SqliteGraphStore
from vibesecure.l1.pending import KINDS
from vibesecure.l1.pipeline import ModelSetup, run_l1
from vibesecure.l0.coverage import list_files
from vibesecure.l2 import run_l2
from vibesecure.l2.pass_through import run_pass_through
from vibesecure.model.budget import Budget
from vibesecure.schema.graph import EdgeType, NodeType

SPEC = check_spec("auth-after-risky-work")
MISS = [{"line": 6, "callee": "getattr(commands,f\"cmd_{name}\")", "reason": "untyped"}]


def examined_route(unresolved: list[dict[str, object]] | None) -> G:
    g = G()
    ep = route(g, "a", "/api/a", ops=())
    extra: dict[str, Any] = {"unresolved_calls": unresolved} if unresolved else {}
    g.node("h:a", NodeType.HANDLER, "a", **extra)
    g.node("h:a#check", NodeType.OPERATION, "check", operation="auth_check")  # a route that does make an identity check
    g.edge("h:a", "h:a#check", EdgeType.INVOKES, operation="auth_check")
    g.edge(ep, "h:a", EdgeType.INVOKES)
    return g


def test_an_unresolved_call_in_code_a_route_runs_is_reported_as_blocking() -> None:
    run = run_pass_through(examined_route(MISS).store, Path("."), SPEC)
    assert run.blocked == [("h:a", "POST /api/a", 'getattr(commands,f"cmd_{name}") (line 6)')]


def test_nothing_is_reported_when_every_call_was_resolved() -> None:
    assert run_pass_through(examined_route(None).store, Path("."), SPEC).blocked == []


def test_a_route_with_no_check_is_not_examined_so_its_gaps_are_not_asked_about() -> None:
    g = G()
    route(g, "b", "/api/b", ops=("db_write",))
    g.node("h:b", NodeType.HANDLER, "b", unresolved_calls=MISS)
    assert run_pass_through(g.store, Path("."), SPEC).blocked == []


def test_the_engine_lists_the_blocking_call_as_a_pending_item(tmp_path: Path) -> None:
    result = run_l2(examined_route(MISS).store, tmp_path, adapter=None, budget=Budget(), model="m", labelled=True)
    (item,) = [p for p in result.pending if p.kind == "resolve_call"]
    assert item.subject == "h:a" and "could not be followed on the way from POST /api/a" in item.why and item.id.startswith("resolve:h:a:")
    assert "resolve_call" in KINDS
    again = run_l2(examined_route(MISS).store, tmp_path, adapter=None, budget=Budget(), model="m", labelled=True)
    assert [p.id for p in again.pending] == [p.id for p in result.pending]  # stable ids


def test_a_real_scan_stores_the_unresolved_call_on_the_function(tmp_path: Path) -> None:
    root = tmp_path / "repo"
    shutil.copytree(FIXTURES / "dynamic-dispatch", root)
    store = SqliteGraphStore()
    run_l1(root, list_files(root), store, None, models=ModelSetup(None, None, "m", "n", "no key"), budget=Budget(), fetch=None, work_dir=tmp_path / "w")
    fn = store.get_node("app/runner.py::run")
    assert fn is not None and isinstance(fn.attrs["unresolved_calls"], list)
    call = fn.attrs["unresolved_calls"][0]
    assert isinstance(call, dict) and call["line"] == 6 and "getattr" in str(call["callee"])
