"""The path ledger: every way in -> dangerous operation path gets one state and its properties (coverage decision 1)."""

import shutil
from pathlib import Path

import pytest

from tests.test_l2_engine import FIXTURES, scan_and_check
from tests.test_taint import decide
from vibesecure.graph.sqlite_store import SqliteGraphStore
from vibesecure.l0.coverage import CoverageReport
from vibesecure.l0.scan import L0Result
from vibesecure.l1.gaps import UNRESOLVED_CALL, Gap
from vibesecure.l2 import L2Result
from vibesecure.l2.paths import PathLedger, PathRecord, account_paths, path_id
from vibesecure.report.verdict import INCOMPLETE, NO_ISSUES, combined_verdict
from vibesecure.schema.evidence import Evidence, ResolvedBy
from vibesecure.schema.graph import Edge, EdgeType, Node, NodeType


@pytest.fixture(scope="module")
def ledger(tmp_path_factory: pytest.TempPathFactory) -> tuple[PathLedger, SqliteGraphStore]:
    root = tmp_path_factory.mktemp("paths") / "repo"
    shutil.copytree(FIXTURES / "taint-paths", root)
    l1, result, store = scan_and_check(root, tmp_path_factory.mktemp("w"), decide)
    return account_paths(store, root, l1.ledger.gaps, result.verdicts), store


def by_function(ledger: PathLedger) -> dict[str, PathRecord]:
    return {p.operation_node.split("::")[-1].split("#")[0]: p for p in ledger.paths if p.source}


def test_every_flow_into_a_dangerous_call_gets_exactly_one_state(ledger: tuple[PathLedger, SqliteGraphStore]) -> None:
    paths = by_function(ledger[0])
    assert {"sql_bad", "sql_ok", "shell_bad", "path_bad", "path_cleaned", "path_wrong", "path_validated"} <= set(paths)
    assert all(p.state in ("reviewed", "ruled_out", "blocked", "unreviewed") for p in ledger[0].paths)
    assert len({p.id for p in ledger[0].paths}) == len(ledger[0].paths)  # one record per path


def test_a_sanitiser_for_the_operations_danger_rules_the_path_out_and_one_for_another_danger_does_not(ledger: tuple[PathLedger, SqliteGraphStore]) -> None:
    paths = by_function(ledger[0])
    cleaned, wrong = paths["path_cleaned"], paths["path_wrong"]
    assert cleaned.state == "ruled_out" and "path" in cleaned.reason
    assert wrong.state != "ruled_out" and wrong.properties["input_filtering"]["status"] == "wrong_cleaner"  # type: ignore[index,call-overload]


def test_a_path_whose_operation_the_agent_answered_for_is_reviewed_and_the_rest_are_open(ledger: tuple[PathLedger, SqliteGraphStore]) -> None:
    paths = by_function(ledger[0])
    assert paths["path_validated"].state == "reviewed"  # the scripted agent judged it, and the answer passed the checks
    assert paths["shell_bad"].state == "unreviewed" and paths["shell_bad"].severity == "critical"
    assert paths["path_bad"] in ledger[0].open
    assert "still open" in ledger[0].summary()


def test_a_request_path_records_identity_and_states_none_found_for_approval_and_isolation(ledger: tuple[PathLedger, SqliteGraphStore]) -> None:
    shell = by_function(ledger[0])["shell_bad"]
    assert shell.kind == "request" and shell.properties["identity"]["status"] != "not_applicable"  # type: ignore[index,call-overload]
    assert shell.properties["isolation"] == {"status": "none_found"}
    assert shell.properties["prompt_rules"] == {"status": "not_checked"}  # filled by a later item, never assumed


def test_the_state_is_stored_on_the_flow_edge(ledger: tuple[PathLedger, SqliteGraphStore]) -> None:
    rec = by_function(ledger[0])["sql_bad"]
    edge = next(e for e in ledger[1].edges(EdgeType.PASSES_UNTRUSTED_TO) if e.source == rec.source and e.target == rec.operation_node)
    assert edge.attrs["coverage"]["id"] == rec.id == path_id(rec.source, rec.operation_node)  # type: ignore[index,call-overload]


def _ev(file: str = "app.py", line: int = 1) -> Evidence:
    return Evidence(file=file, start_line=line, end_line=line, extraction_method="t")


def test_an_operation_with_no_way_in_is_listed_and_one_an_unfollowed_call_may_reach_is_blocked_with_a_resolve_item(tmp_path: Path) -> None:
    store = SqliteGraphStore(tmp_path / "g.db")
    for fid in ("app.py::run_job", "app.py::helper"):
        store.upsert_node(Node(id=fid, type=NodeType.FUNCTION, name=fid, evidence=_ev(), confidence=1.0, resolved_by=ResolvedBy.STATIC))
    for fid, op in (("app.py::run_job", "shell"), ("app.py::helper", "file_write")):
        oid = f"{fid}#{op}:x"
        store.upsert_node(Node(id=oid, type=NodeType.OPERATION, name=op, evidence=_ev(), confidence=1.0, resolved_by=ResolvedBy.STATIC, attrs={"operation": op}))
        store.upsert_edge(Edge(source=fid, target=oid, type=EdgeType.INVOKES, evidence=_ev(), confidence=1.0, resolved_by=ResolvedBy.STATIC, attrs={"operation": op}))
    gap = Gap("worker.py:9: call through self.jobs[name].run_job not resolved (container)", UNRESOLVED_CALL, "worker.py::Worker.tick", "worker.py", 9, "container")
    ledger = account_paths(store, tmp_path, [gap], {})
    rec = {p.operation: p for p in ledger.paths}
    assert rec["shell"].state == "blocked" and rec["shell"].kind == "no_known_way_in" and rec["shell"].severity == "critical"
    assert [i.id for i in ledger.pending] == ["resolve:worker.py::Worker.tick:self.jobs[name].run_job"]  # the key the call resolver reads
    assert rec["file_write"].state == "unreviewed" and "no known way in" in rec["file_write"].reason  # listed, never read as safe
    assert store.get_node("app.py::helper#file_write:x").attrs["coverage"]["state"] == "unreviewed"  # type: ignore[union-attr,index,call-overload]
    store.close()


def test_open_high_or_critical_paths_keep_a_clean_scan_from_saying_no_issues_found(tmp_path: Path) -> None:
    l0 = L0Result(findings=[], runs=[], coverage=CoverageReport(files=[], languages=[]), raw=[])
    assert combined_verdict(l0, L2Result()).status == NO_ISSUES
    verdict = combined_verdict(l0, L2Result(), open_paths=3)
    assert verdict.status == INCOMPLETE and "3 high, critical or unrated path(s)" in verdict.text
