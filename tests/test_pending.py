"""Scans with no model key: what runs on reviewed knowledge packs, and what waits for review (D12)."""

import shutil
from pathlib import Path

import pytest

from tests.helpers import finding
from tests.test_l2_engine import FIXTURES
from tests.test_l2_checks import G, route, spec as check_spec
from tests.test_report import l0_for
from tests.agent import judge_says, l2_with_agent
from vibesecure.graph.sqlite_store import SqliteGraphStore
from vibesecure.l0.coverage import list_files
from vibesecure.l1.pending import KINDS, PendingItem, collect_pending, count_by_kind
from vibesecure.l1.pipeline import L1Result, run_l1
from vibesecure.l2 import L2Result, run_l2
from vibesecure.l2.candidates import Candidate
from vibesecure.l2.engine import CheckRun
from vibesecure.report.json_report import build_report
from vibesecure.report.verdict import INCOMPLETE, ISSUES_FOUND, NO_ISSUES, combined_verdict
from vibesecure.schema.finding import Severity
from vibesecure.schema.graph import EdgeType, NodeType



def scan(root: Path, tmp: Path) -> tuple[L1Result, L2Result, SqliteGraphStore]:
    store = SqliteGraphStore()
    l1 = run_l1(root, list_files(root), store, None, fetch=None, work_dir=tmp / "w")
    labelled = bool(l1.labels.labels) or not any(p.kind == "label_call" for p in l1.pending)
    return l1, run_l2(store, root, labelled=labelled), store


@pytest.fixture(scope="module")
def taint(tmp_path_factory: pytest.TempPathFactory) -> tuple[L1Result, L2Result, SqliteGraphStore]:
    return scan(FIXTURES / "taint-paths", tmp_path_factory.mktemp("t"))


@pytest.fixture(scope="module")
def order(tmp_path_factory: pytest.TempPathFactory) -> tuple[L1Result, L2Result, SqliteGraphStore]:
    return scan(FIXTURES / "auth-order", tmp_path_factory.mktemp("o"))


def test_with_no_key_a_library_a_pack_covers_is_labelled_and_the_checks_run(taint: tuple[L1Result, L2Result, SqliteGraphStore]) -> None:
    l1, l2, _ = taint
    assert l1.labels.by_source() == {"knowledge": 2} and l2.not_run == [] and len(l2.runs) == 20
    shell = [f for f in l2.findings if f.check_id == "untrusted-input-to-dangerous-call"]
    assert len(shell) == 2 and {f.severity for f in shell} == {Severity.CRITICAL, Severity.HIGH}  # subprocess.run from the pack's label; the one without shell=True a step lower, found with no answers at all



def test_what_nothing_covered_is_listed_as_pending_not_guessed(taint: tuple[L1Result, L2Result, SqliteGraphStore]) -> None:
    l1, _, _ = taint
    by_kind = count_by_kind(l1.pending)
    assert by_kind["label_call"] >= 3 and by_kind["classify_package"] == 2 and by_kind["role"] >= 1
    subjects = {p.subject for p in l1.pending if p.kind == "label_call"}
    assert "pypi:asyncpg asyncpg.Connection.execute" in subjects and not any("subprocess" in s for s in subjects)  # the pack answered subprocess
    assert all(p.why for p in l1.pending) and {p.kind for p in l1.pending} <= set(KINDS)


def test_when_nothing_was_labelled_the_checks_do_not_run_and_say_why(order: tuple[L1Result, L2Result, SqliteGraphStore]) -> None:
    l1, l2, _ = order
    assert l1.labels.by_source() == {} and len(l2.not_run) == 20 and l2.findings == []
    assert all("none was labelled" in r.not_run for r in l2.runs)
    assert {p.subject for p in l1.pending if p.kind == "label_call"} >= {"pypi:fastapi fastapi.APIRouter.post", "pypi:asyncpg asyncpg.Connection.execute"}


def test_a_repo_with_nothing_to_label_still_runs_its_checks(tmp_path: Path) -> None:
    root = tmp_path / "repo"
    root.mkdir()
    (root / "app.py").write_text("def add(a, b):\n    return a + b\n", encoding="utf-8")
    l1, l2, _ = scan(root, tmp_path)
    assert l1.pending == [] and l2.not_run == [] and len(l2.runs) == 20 and l2.findings == []


def test_pending_ids_do_not_move_when_lines_are_added_above(tmp_path: Path) -> None:
    root = tmp_path / "repo"
    shutil.copytree(FIXTURES / "auth-order", root)
    first, _, _ = scan(root, tmp_path / "a")
    api = root / "app" / "api.py"
    api.write_text("# one\n# two\n\n" + api.read_text(encoding="utf-8"), encoding="utf-8")
    second, _, _ = scan(root, tmp_path / "b")
    assert [p.id for p in first.pending] == [p.id for p in second.pending] and first.pending


def test_stdlib_calls_nobody_would_care_about_are_not_listed(tmp_path: Path) -> None:
    root = tmp_path / "repo"
    root.mkdir()
    (root / "app.py").write_text("import math\nimport zipfile\n\n\ndef f(x):\n    zipfile.ZipFile(x)\n    return math.sqrt(2)\n", encoding="utf-8")
    l1, _, _ = scan(root, tmp_path)
    subjects = {p.subject for p in l1.pending}
    assert any("zipfile" in s for s in subjects) and not any("math" in s for s in subjects)


def test_the_collector_with_no_graph_finds_only_packages_and_roles() -> None:
    from vibesecure.l1.labels import LabelResult

    items = collect_pending(None, LabelResult(), [], ["a.py::check"])
    assert items == [PendingItem("role", "role:a.py::check", "a.py::check", items[0].why, "a.py")]


# ---------------------------------------------------------------------------- judge rows


def ambiguous() -> Candidate:
    return Candidate(check_spec("route-without-auth"), "ep:a", ("h:a",), "d", Severity.HIGH, 0.5, True)


def test_an_ambiguous_row_with_no_judge_is_listed_as_pending_and_still_reported(tmp_path: Path) -> None:
    (tmp_path / "a.ts").write_text("export function logRequest(req: any) {\n  console.log(req.url);\n}\n", encoding="utf-8")
    g = G()
    route(g, "a", "/api/a")
    g.node("guard", NodeType.MIDDLEWARE, "logRequest")
    g.edge("h:a", "guard", EdgeType.GUARDED_BY)
    result = run_l2(g.store, tmp_path, labelled=True)
    assert [p.kind for p in result.pending] == ["judge"] and result.pending[0].id == "judge:route-without-auth:ep:a" and "coding agent" in result.pending[0].why
    assert len(result.findings) == 1  # kept as a finding, lower confidence, and listed as unread
    with_judge = l2_with_agent(g.store, tmp_path, judge_says("confirmed"), labelled=True)
    assert with_judge.pending == [] and len(with_judge.findings) == 1


# ---------------------------------------------------------------------------- verdict and report


def test_a_scan_with_nothing_found_but_work_unreviewed_is_incomplete() -> None:
    clean, empty = l0_for(["a.py"]), L2Result()
    assert combined_verdict(clean, empty).status == NO_ISSUES
    v = combined_verdict(clean, empty, pending=4)
    assert v.status == INCOMPLETE and "4 item(s) are unreviewed" in v.text and "your coding agent can review them" in v.text  # no model key since option C (2026-11-09)


def test_findings_with_unreviewed_work_say_so() -> None:
    with_finding = L2Result(runs=[CheckRun("x", "t")], findings=[finding()])
    v = combined_verdict(l0_for(["a.py"]), with_finding, pending=3)
    assert v.status == ISSUES_FOUND and v.text.endswith("; 3 item(s) are unreviewed")


def test_report_json_lists_the_pending_items_and_where_labels_came_from(taint: tuple[L1Result, L2Result, SqliteGraphStore]) -> None:
    l1, l2, _ = taint
    report = build_report(FIXTURES / "taint-paths", combined_verdict(l0_for(["a.py"]), l2, pending=len(l1.pending) + len(l2.pending)), l0_for(["a.py"]), l1, l2)
    pending = report["pending_review"]
    assert pending["total"] == len(l1.pending) + len(l2.pending) and len(l2.pending) == 1 and pending["label_sources"] == {"knowledge": 2} and pending["by_kind"]["classify_package"] == 2
    item = pending["items"][0]
    assert set(item) == {"kind", "id", "subject", "why", "file", "line"} and item["id"].startswith(("label:", "classify:", "role:"))


def test_the_agent_is_asked_about_built_in_calls_like_open_and_eval() -> None:
    """Built-ins come as `builtins.open`: they must pass the filter that keeps uninteresting standard-library calls out."""
    from vibesecure.l1.pending import _interesting_stdlib

    assert _interesting_stdlib("builtins.open") and _interesting_stdlib("builtins.eval") and _interesting_stdlib("builtins.exec")
    assert _interesting_stdlib("subprocess.run") and not _interesting_stdlib("builtins.len") and not _interesting_stdlib("string.capwords")
