"""tool-acts-with-app-privilege: a tool acting with the app's rights instead of the user's (no model)."""

from pathlib import Path
from typing import Any

from tests.test_flows import INSERT, py, ts  # noqa: F401  (fixtures)
from tests.test_l2_checks import G, spec as check_spec
from vibesecure.graph.sqlite_store import SqliteGraphStore
from vibesecure.l1.pipeline import L1Result
from vibesecure.l2.candidates import Candidate
from vibesecure.l2.privilege import run_privilege
from vibesecure.schema.finding import Severity
from vibesecure.schema.graph import NodeType

SPEC = check_spec("tool-acts-with-app-privilege")


def build(ops: list[tuple[str, str, dict[str, Any]]], approval: bool = False) -> G:
    g = G().node("t#tool", NodeType.TOOL, "save", reaches=[o[0] for o in ops], needs_approval=approval, privilege="write")
    for op_id, kind, attrs in ops:
        g.node(op_id, NodeType.OPERATION, op_id.split("#")[-1], operation=kind, **attrs)
    return g


def run(g: G) -> list[Candidate]:
    return run_privilege(g.store, Path("."), SPEC).candidates


def test_a_tool_writing_a_store_nothing_filters_by_user_is_high_and_definite() -> None:
    (c,) = run(build([("w#insert", "db_write", {"tenancy": {"status": "no_filter_seen"}})]))
    assert c.subject == "t#tool" and c.severity == Severity.HIGH and c.judge is False and "without a filter by user" in c.detail


def test_reading_unscoped_or_calling_out_with_a_shared_key_is_medium_and_judged() -> None:
    (c,) = run(build([("r#select", "db_read", {"tenancy": {"status": "filtered_other"}})]))
    assert c.severity == Severity.MEDIUM and c.judge is True
    (k,) = run(build([("h#post", "http_request", {"credential": {"scope": "service", "env": ["MAIL_API_KEY"]}})]))
    assert "the app's own key" in k.detail and "MAIL_API_KEY" in k.detail


def test_a_store_filtered_by_user_a_per_user_key_or_an_approval_step_means_no_finding() -> None:
    assert run(build([("w#insert", "db_write", {"tenancy": {"status": "identity_filtered"}})])) == []
    assert run(build([("h#post", "http_request", {"credential": {"scope": "none_seen", "env": []}})])) == []
    assert run(build([("w#insert", "db_write", {"tenancy": {"status": "no_filter_seen"}})], approval=True)) == []


def test_an_unreadable_query_counts_as_not_scoped() -> None:
    (c,) = run(build([("w#insert", "db_write", {})]))
    assert "(unreadable)" in c.detail


def test_the_typescript_save_note_tool_writes_notes_for_any_user(ts: tuple[L1Result, SqliteGraphStore]) -> None:  # noqa: F811
    _, store = ts
    (c,) = run_privilege(store, Path("."), SPEC).candidates
    assert c.subject == "lib/tools.ts::tools.saveNote.execute#tool" and c.severity == Severity.HIGH and INSERT in c.related


def test_the_python_apps_tools_reach_nothing(py: tuple[L1Result, SqliteGraphStore]) -> None:  # noqa: F811
    _, store = py
    assert run_privilege(store, Path("."), SPEC).candidates == []
