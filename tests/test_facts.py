"""The facts engine and the four checks built on it: bounds, isolation, config and concurrency (no model)."""

from pathlib import Path
from typing import Any, cast

import pytest
import yaml
from pydantic import JsonValue

from tests.test_concurrency import APP as CONCURRENT_APP
from tests.test_concurrency import scan as concurrent_scan
from tests.test_flows import py, ts  # noqa: F401  (fixtures)
from tests.test_l2_checks import G, spec as check_spec
from vibesecure.graph.sqlite_store import SqliteGraphStore
from vibesecure.l1.pipeline import L1Result
from vibesecure.l2 import run_l2
from vibesecure.l2.candidates import Candidate
from vibesecure.l2.facts import holds, run_facts, validate_params, values
from vibesecure.model.budget import Budget
from vibesecure.schema.finding import Severity
from vibesecure.schema.graph import NodeType


# ---------------------------------------------------------------------------- the condition language


def node(**attrs: Any) -> dict[str, Any]:
    return {"id": "n", "type": "Memory", "name": "notes", "attrs": attrs}


def cond(path: str, op: str, value: JsonValue = None) -> dict[str, JsonValue]:
    return {"path": path, "op": op, "value": value}


def test_paths_walk_dicts_and_run_over_lists() -> None:
    n = node(a={"b": 1}, items=[{"t": "x"}, {"t": "y"}, {"u": 1}])
    assert values(n, "attrs.a.b") == [1] and values(n, "attrs.missing.b") == [] and values(n, "attrs.items[].t") == ["x", "y"]


def test_empty_means_none_blank_empty_list_or_dict_and_false_and_zero_are_not_empty() -> None:
    n = node(none=None, blank="", lst=[], dct={}, no=False, zero=0, text="x")
    assert [holds(cond(f"attrs.{k}", "present"), n) for k in ("none", "blank", "lst", "dct")] == [False] * 4
    assert [holds(cond(f"attrs.{k}", "present"), n) for k in ("no", "zero", "text")] == [True] * 3
    assert holds(cond("attrs.gone", "absent"), n) and holds(cond("attrs.none", "absent"), n)


@pytest.mark.parametrize(
    ("op", "path", "value", "expected"),
    [
        ("equals", "attrs.s", "none", True), ("equals", "attrs.s", "all", False), ("equals", "attrs.flag", True, True), ("equals", "attrs.gone", True, False),
        ("not_equals", "attrs.s", "all", True), ("not_equals", "attrs.s", "none", False), ("not_equals", "attrs.gone", "all", False),
        ("in", "attrs.s", ["none", "some"], True), ("in", "attrs.s", ["all"], False),
        ("not_in", "attrs.s", ["all"], True), ("not_in", "attrs.s", ["none"], False), ("not_in", "attrs.gone", ["all"], False),
        ("any_in", "attrs.tags[]", ["b", "z"], True), ("any_in", "attrs.tags[]", ["z"], False),
        ("none_in", "attrs.tags[]", ["z"], True), ("none_in", "attrs.tags[]", ["a"], False), ("none_in", "attrs.gone[]", ["a"], True),
        ("not_true", "attrs.flag", None, False), ("not_true", "attrs.off", None, True), ("not_true", "attrs.gone", None, True),
        ("gte", "attrs.n", 2, True), ("gte", "attrs.n", 3, False), ("gte", "attrs.flag", 1, False), ("gte", "attrs.s", 1, False),
    ],
)
def test_every_operation(op: str, path: str, value: JsonValue, expected: bool) -> None:
    n = node(s="none", flag=True, off=False, n=2, tags=["a", "b"])
    assert holds(cond(path, op, value), n) is expected


def test_an_unknown_operation_never_matches_and_is_rejected_when_the_playbook_loads() -> None:
    assert holds(cond("attrs.s", "matches", ".*"), node(s="x")) is False
    bad = check_spec("unbounded-agent-loop").model_copy(update={"params": {"node_types": ["Memory"], "when": [{"path": "attrs.s", "op": "matches"}]}})
    assert "bad condition" in validate_params(bad)
    for params in ({"node_types": ["Memory"], "when": []}, {"node_types": [], "when": [cond("a", "present")]}, {"when": [cond("a", "present")]}):
        assert validate_params(bad.model_copy(update={"params": params})) != ""


def test_a_broken_playbook_means_the_check_did_not_run_not_that_it_found_nothing(tmp_path: Path) -> None:
    checks = tmp_path / "checks"
    checks.mkdir()
    body = {"id": "bad-facts", "title": "t", "lane": "app", "severity": "high", "fix_type": "guidance", "engine": "facts",
            "params": {"node_types": ["Memory"], "when": [{"path": "attrs.x", "op": "matches"}]}}  # fmt: skip
    (checks / "bad-facts.yaml").write_text(yaml.safe_dump(body), encoding="utf-8")
    result = run_l2(G().store, tmp_path, adapter=None, budget=Budget(), model="m", labelled=True, checks_dir=checks)
    assert [r.check_id for r in result.not_run] == ["bad-facts"] and "bad condition" in result.not_run[0].not_run and result.findings == []


# ------------------------------------------------------------------------------------- the four checks


def run(check: str, g: G) -> list[Candidate]:
    return run_facts(g.store, Path("."), check_spec(check)).candidates


def loop_call(controls: dict[str, Any]) -> G:
    return G().node("call", NodeType.LLM_CALL, "ask", operation="llm_call", harness={"controls": controls})


def test_an_agent_loop_with_no_step_limit_is_a_candidate() -> None:
    (c,) = run("unbounded-agent-loop", loop_call({"loop": "f#loop", "bounded": False, "step_limit": None}))
    assert c.subject == "call" and c.severity == Severity.MEDIUM and c.confidence == 0.6 and c.judge is False
    assert "keeps calling the model and its tools with no limit" in c.detail and "f#loop" in c.detail


def test_a_loop_whose_bound_was_never_established_is_also_a_candidate_but_a_bounded_one_is_not() -> None:
    assert len(run("unbounded-agent-loop", loop_call({"loop": "f#loop"}))) == 1  # bounded unknown
    assert run("unbounded-agent-loop", loop_call({"loop": "f#loop", "bounded": True, "step_limit": "range(5)"})) == []
    assert run("unbounded-agent-loop", loop_call({"loop": None, "bounded": None})) == []  # no loop around it: nothing to bound


def memory(**attrs: Any) -> G:
    base = {"tenancy": {"keyed_by_identity": "none"}, "written_by": ["w1"], "read_into": ["call"], **attrs}
    return G().node("mem", NodeType.MEMORY, "notes", **base)


def test_a_memory_store_not_keyed_by_user_that_is_read_into_a_prompt_is_a_candidate() -> None:
    (c,) = run("memory-shared-across-users", memory())
    assert c.subject == "mem" and c.severity == Severity.HIGH and c.related == ("w1",) and "(status: none)" in c.detail
    assert len(run("memory-shared-across-users", memory(tenancy={"keyed_by_identity": "some"}))) == 1


def test_keyed_unknown_or_unread_memory_is_not_a_candidate() -> None:
    assert run("memory-shared-across-users", memory(tenancy={"keyed_by_identity": "all"})) == []
    assert run("memory-shared-across-users", memory(tenancy={"keyed_by_identity": "unknown"})) == []  # nothing was read: not a claim either way
    assert run("memory-shared-across-users", memory(read_into=[])) == [] and run("memory-shared-across-users", memory(written_by=[])) == []


def env(**attrs: Any) -> G:
    base = {"kind": "env_var", "secret_like": True, "empty_when_missing": True, "required": False, "read_late": True, **attrs}
    return G().node("input:env:API_TOKEN", NodeType.RUNTIME_INPUT, "API_TOKEN", **base)


def test_a_secret_setting_that_becomes_empty_and_is_read_late_is_a_candidate() -> None:
    (c,) = run("secret-env-fails-open", env())
    assert c.subject == "input:env:API_TOKEN" and c.confidence == 0.5 and "API_TOKEN looks like a secret" in c.detail


@pytest.mark.parametrize("change", [{"required": True}, {"secret_like": False}, {"empty_when_missing": False}, {"read_late": False}, {"kind": "cli_flag"}])
def test_each_condition_is_needed_for_the_secret_check(change: dict[str, Any]) -> None:
    assert run("secret-env-fails-open", env(**change)) == []


def shared(**attrs: Any) -> G:
    return G().node("state:a.py::CACHE", NodeType.SHARED_STATE, "CACHE", **{"unlocked_concurrent_writers": 2, "written_by": ["w1", "w2"], **attrs})


def test_shared_state_written_concurrently_without_a_lock_is_a_reliability_candidate() -> None:
    (c,) = run("unlocked-shared-state", shared())
    assert c.related == ("w1", "w2") and c.severity == Severity.MEDIUM and "written by 2 function(s) that can run at the same time" in c.detail
    assert run("unlocked-shared-state", shared(unlocked_concurrent_writers=0)) == [] and run("unlocked-shared-state", G().node("s", NodeType.SHARED_STATE, "S")) == []


def test_the_finding_category_comes_from_the_playbook_and_defaults_to_the_lane() -> None:
    g = shared()
    g.node("mem", NodeType.MEMORY, "notes", tenancy={"keyed_by_identity": "none"}, written_by=["w"], read_into=["c"])
    result = run_l2(g.store, Path("."), adapter=None, budget=Budget(), model="m", labelled=True)
    got = {f.check_id: f.category for f in result.findings}
    assert got == {"unlocked-shared-state": "reliability", "memory-shared-across-users": "ai"}


# ------------------------------------------------------------------------------- on the real fixtures


def found(store: SqliteGraphStore, check: str) -> list[Candidate]:
    return run_facts(store, Path("."), check_spec(check)).candidates


def test_the_typescript_app_stores_notes_that_nothing_filters_by_user(ts: tuple[L1Result, SqliteGraphStore]) -> None:  # noqa: F811
    _, store = ts
    (c,) = found(store, "memory-shared-across-users")
    assert "notes" in c.detail and c.related == ("lib/notes.ts::saveNote#db_write:from.insert",)
    assert found(store, "unbounded-agent-loop") == [] and found(store, "secret-env-fails-open") == []  # its loop has maxSteps; it reads no secret


def test_the_python_app_has_a_bounded_loop_and_shared_state_a_request_path_writes(py: tuple[L1Result, SqliteGraphStore]) -> None:  # noqa: F811
    _, store = py
    assert found(store, "unbounded-agent-loop") == []
    assert [c.subject for c in found(store, "unlocked-shared-state")] == ["state:app/agent/tools.py::PENDING"]  # actions waiting for approval, appended to from a request path


def test_the_concurrency_app_flags_the_variables_written_without_the_lock_and_not_the_locked_write(tmp_path: Path) -> None:
    _, store = concurrent_scan(tmp_path, {"app.py": CONCURRENT_APP})
    got = {c.subject.rsplit("::", 1)[-1]: c for c in found(store, "unlocked-shared-state")}
    assert set(got) == {"CACHE", "COUNT"} and cast(str, got["CACHE"].detail).startswith("CACHE is written by 2 function(s)")  # work and coro; safe() holds the lock
