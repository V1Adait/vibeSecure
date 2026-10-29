"""The must_pass_through engine and the checks built on it (recorded answers only)."""

import re
import shutil
from pathlib import Path
from typing import Any, cast

import pytest

from tests.test_classify import Scripted
from tests.test_l2_engine import FIXTURES, judge_says, scan_and_check, scripted
from vibesecure.graph.sqlite_store import SqliteGraphStore
from vibesecure.l1.pipeline import L1Result
from vibesecure.l2 import L2Result, run_l2
from vibesecure.l2.catalogue_loader import CatalogueError, load_catalogue
from vibesecure.l2.pass_through import run_pass_through
from vibesecure.model.adapter import ModelRequest
from vibesecure.model.budget import Budget
from vibesecure.schema.catalogue import CheckSpec
from vibesecure.schema.finding import Finding, FixType, Severity

ROLES = {
    "authenticate": ("identity_check", 'raise PermissionError("unauthorised")'),
    "is_authed": ("identity_check", 'bool(request.headers.get("Authorization"))'),
}
BASE = scripted(
    [("APIRouter.post", "route", False, []), ("APIRouter.get", "route", False, []), ("Connection.execute", "db_write", False, ["0"])],
    {"fastapi": "http_server", "asyncpg": "db_client"},
)


def decide(request: ModelRequest) -> dict[str, Any]:
    if request.kind != "label-roles":
        return BASE(request)  # type: ignore[no-any-return]
    out = []
    for marker, name in re.findall(r"^(F\d+) \| (\w+) \|", request.code_slice, re.M):
        role, quote = ROLES.get(name, ("none", ""))
        out.append({"id": marker, "role": role, "evidence_quote": quote, "failure": "unknown", "neutralises": [], "confidence": 0.9})
    return {"functions": out}


@pytest.fixture(scope="module")
def scanned(tmp_path_factory: pytest.TempPathFactory) -> tuple[L1Result, L2Result, SqliteGraphStore, Path]:
    root = tmp_path_factory.mktemp("order") / "repo"
    shutil.copytree(FIXTURES / "auth-order", root)
    l1, result, store = scan_and_check(root, tmp_path_factory.mktemp("w"), decide)
    return l1, result, store, root


def A(f: Finding) -> dict[str, Any]:
    return cast(dict[str, Any], f.attrs)


def by_route(result: L2Result, check: str) -> dict[str, Finding]:
    return {f.message.split(": ", 1)[1].split(" ")[1]: f for f in result.findings if f.check_id == check}


def ordered(scanned: tuple[L1Result, L2Result, SqliteGraphStore, Path]) -> dict[str, Finding]:
    return by_route(scanned[1], "auth-after-risky-work")


# ---------------------------------------------------------------------------------- the fixture


def test_the_routes_whose_check_is_late_skipped_or_toothless_are_found_and_the_others_are_not(scanned: tuple[L1Result, L2Result, SqliteGraphStore, Path]) -> None:
    assert set(ordered(scanned)) == {"/late", "/branch", "/lenient", "/ignored", "/via-helper-late"}
    # /safe and /via-helper-safe check first and stop on failure; /anonymous has no check at all (the other check's finding)


def test_each_finding_says_how_the_check_fails_to_protect(scanned: tuple[L1Result, L2Result, SqliteGraphStore, Path]) -> None:
    found = ordered(scanned)
    status = {route: A(f)["status"] for route, f in found.items()}
    assert status == {
        "/late": "bypass_skipped", "/branch": "bypass_skipped", "/via-helper-late": "bypass_skipped",
        "/lenient": "bypass_failure_continues", "/ignored": "result_ignored",
    }  # fmt: skip
    assert "carries on" in found["/lenient"].message and "never looked at" in found["/ignored"].message
    assert "without running that check" in found["/late"].message


def test_a_check_in_a_helper_is_found_through_the_call_chain(scanned: tuple[L1Result, L2Result, SqliteGraphStore, Path]) -> None:
    found = ordered(scanned)
    assert A(found["/via-helper-late"])["frames"] == ["app/api.py::via_helper_late", "app/api.py::late_save", "app/store.py::save_note"]  # the write is two calls down
    assert A(found["/via-helper-late"])["check_in"] == "app/api.py::late_save"  # the check is in the helper, after the write
    assert A(found["/late"])["check_in"] == "app/api.py::late"


def test_definite_findings_need_no_judge_and_ambiguous_ones_get_one(scanned: tuple[L1Result, L2Result, SqliteGraphStore, Path]) -> None:
    found = ordered(scanned)
    assert all("judge" not in found[r].attrs and found[r].confidence == 0.75 for r in ("/late", "/branch", "/lenient", "/via-helper-late"))
    judged = A(found["/ignored"])["judge"]
    assert isinstance(judged, dict) and judged["verdict"] == "confirmed"


def test_the_finding_carries_the_path_that_gets_past_the_check(scanned: tuple[L1Result, L2Result, SqliteGraphStore, Path]) -> None:
    witness = A(ordered(scanned)["/late"])["witness"]
    assert isinstance(witness, list) and witness
    steps = [w for w in witness if isinstance(w, dict)]
    assert all(s["file"] == "app/api.py" and isinstance(s["line"], int) and s["start_byte"] <= s["end_byte"] for s in steps)
    assert steps[-1]["kind"] == "stmt"  # it ends on the statement that does the work


def test_the_finding_names_its_playbook_references_and_a_fix(scanned: tuple[L1Result, L2Result, SqliteGraphStore, Path]) -> None:
    f = ordered(scanned)["/late"]
    assert f.fix_type == FixType.GUIDANCE and f.severity == Severity.HIGH and f.needs_verification is True
    refs = A(f)["references"]
    assert isinstance(refs, list) and {r["id"] for r in refs} >= {"A01", "API2", "CWE-306", "CWE-696"}
    assert all(r["edition_verified"] is False for r in refs)
    assert isinstance(A(f)["fix"], str) and "first thing that happens" in A(f)["fix"]


def test_the_two_route_checks_do_not_report_the_same_route(scanned: tuple[L1Result, L2Result, SqliteGraphStore, Path]) -> None:
    no_auth = by_route(scanned[1], "route-without-auth")
    assert set(no_auth) == {"/anonymous"} and not (set(no_auth) & set(ordered(scanned)))


def test_the_finding_id_does_not_move_when_lines_are_added_above(scanned: tuple[L1Result, L2Result, SqliteGraphStore, Path], tmp_path: Path) -> None:
    root = tmp_path / "repo"
    shutil.copytree(FIXTURES / "auth-order", root)
    api = root / "app" / "api.py"
    api.write_text("# one\n# two\n# three\n" + api.read_text(encoding="utf-8"), encoding="utf-8")
    _, shifted, _ = scan_and_check(root, tmp_path / "w", decide)
    assert {r: f.id for r, f in by_route(shifted, "auth-after-risky-work").items()} == {r: f.id for r, f in ordered(scanned).items()}


def test_the_judge_can_suppress_an_ambiguous_finding_only_with_a_quote_from_the_code(scanned: tuple[L1Result, L2Result, SqliteGraphStore, Path]) -> None:
    _, _, store, root = scanned
    quote = "is_authed(request)"
    result = run_l2(store, root, adapter=Scripted(judge_says("mitigated", quote)), budget=Budget(), model="m", labelled=True)
    assert "/ignored" not in by_route(result, "auth-after-risky-work") and any(f.check_id == "auth-after-risky-work" and "/ignored" in f.message for f, _ in result.suppressed)
    wrong = run_l2(store, root, adapter=Scripted(judge_says("mitigated", "no such text anywhere")), budget=Budget(), model="m", labelled=True)
    assert "/ignored" in by_route(wrong, "auth-after-risky-work")  # a quote that is not in the code does not suppress


# --------------------------------------------------------------------- the engine, with other params


def spec(**params: Any) -> CheckSpec:
    base = next(s for s in load_catalogue() if s.id == "auth-after-risky-work")
    return base.model_copy(update={"params": {**base.params, **params}})


def test_public_looking_routes_are_skipped(scanned: tuple[L1Result, L2Result, SqliteGraphStore, Path]) -> None:
    _, _, store, root = scanned
    routes = {c.detail.split(" ")[1] for c in run_pass_through(store, root, spec(public_words=["late", "branch"])).candidates}
    assert routes == {"/lenient", "/ignored"}  # "late" is also in /via-helper-late


def test_a_shallow_depth_does_not_reach_work_behind_a_helper(scanned: tuple[L1Result, L2Result, SqliteGraphStore, Path]) -> None:
    _, _, store, root = scanned
    shallow = {c.detail.split(" ")[1] for c in run_pass_through(store, root, spec(max_depth=1)).candidates}
    assert "/via-helper-late" not in shallow and "/late" in shallow


def test_only_the_named_operations_count_as_checks(scanned: tuple[L1Result, L2Result, SqliteGraphStore, Path]) -> None:
    _, _, store, root = scanned
    assert run_pass_through(store, root, spec(check_operations=["authorize"])).candidates == []  # no authorize call exists: no route has a check


def test_work_that_is_not_protected_is_not_reported_when_it_is_not_in_the_list(scanned: tuple[L1Result, L2Result, SqliteGraphStore, Path]) -> None:
    _, _, store, root = scanned
    assert run_pass_through(store, root, spec(protected_operations=["shell"])).candidates == []


def test_code_that_cannot_be_read_is_counted_not_called_clean(scanned: tuple[L1Result, L2Result, SqliteGraphStore, Path], tmp_path: Path) -> None:
    _, _, store, _ = scanned
    run = run_pass_through(store, tmp_path, spec())  # a root with none of the files
    assert run.candidates == [] and run.unverified >= 5
    result = run_l2(store, tmp_path, adapter=None, budget=Budget(), model="m", labelled=True)
    assert "could not be verified" in result.summary() and not by_route(result, "auth-after-risky-work")


# ------------------------------------------------------------------------------------ the format


def test_a_playbook_needs_what_its_engine_needs(tmp_path: Path) -> None:
    base = {"id": "x", "title": "t", "lane": "app", "severity": "high", "fix_type": "guidance"}
    for name, extra in (("no-query", {"engine": "sql"}), ("no-params", {"engine": "must_pass_through"})):
        (tmp_path / f"{name}.yaml").write_text("\n".join(f"{k}: {v}" for k, v in {**base, "id": name, **extra}.items()), encoding="utf-8")
        with pytest.raises(CatalogueError):
            load_catalogue(tmp_path)
        (tmp_path / f"{name}.yaml").unlink()


def test_the_shipped_playbooks_declare_references_and_a_judge_question() -> None:
    new = [s for s in load_catalogue() if s.id in ("auth-after-risky-work", "untrusted-content-steers-privileged-model")]
    assert len(new) == 2 and all(s.references and s.judge_question and s.fix_template for s in new)
    assert {s.engine for s in new} == {"sql", "must_pass_through"}
    assert next(s for s in load_catalogue() if s.id == "untrusted-input-to-dangerous-call").engine == "taint"
    assert next(s for s in load_catalogue() if s.id == "prompt-only-constraint").engine == "claim_vs_enforcement"
    assert next(s for s in load_catalogue() if s.id == "lethal-trifecta").engine == "co_occurrence"
    assert {s.engine for s in load_catalogue() if s.id in ("unbounded-agent-loop", "memory-shared-across-users", "secret-env-fails-open", "unlocked-shared-state")} == {"facts"}
