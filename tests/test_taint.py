"""The taint engine and the check built on it: outside input to a dangerous call (recorded answers only)."""

import re
import shutil
from pathlib import Path
from typing import Any, cast

import pytest

from tests.helpers import node
from tests.test_classify import Scripted
from tests.test_l2_engine import FIXTURES, judge_says, scan_and_check, scripted
from vibesecure.graph.sqlite_store import SqliteGraphStore
from vibesecure.l1.pipeline import L1Result
from vibesecure.l2 import L2Result, run_l2
from vibesecure.l2.catalogue_loader import load_catalogue
from vibesecure.l2.taint import run_taint, unsafe_as_written
from vibesecure.model.adapter import ModelRequest
from vibesecure.model.budget import Budget
from vibesecure.schema.catalogue import CheckSpec
from vibesecure.schema.finding import Finding, FixType, Severity
from vibesecure.schema.graph import NodeType

CHECK = "untrusted-input-to-dangerous-call"
BASE = scripted(
    [("APIRouter.post", "route", False, []), ("Connection.execute", "db_write", False, ["0"]), ("open", "file_write", False, ["0"])],
    {"fastapi": "http_server", "asyncpg": "db_client"},
)
ROLES = {
    "clean_path": ("sanitiser", "os.path.realpath(os.path.join(base, name))", ["path"], "unknown"),
    "escape_html": ("sanitiser", "html.escape(text)", ["html"], "unknown"),
    "check_name": ("validator", "name.isalnum()", [], "raises"),
}


def decide(request: ModelRequest) -> dict[str, Any]:
    if request.kind != "label-roles":
        return BASE(request)  # type: ignore[no-any-return]
    out = []
    for marker, name in re.findall(r"^(F\d+) \| (\w+) \|", request.code_slice, re.M):
        role, quote, neutralises, failure = ROLES.get(name, ("none", "", [], "unknown"))
        out.append({"id": marker, "role": role, "evidence_quote": quote, "failure": failure, "neutralises": neutralises, "confidence": 0.9})
    return {"functions": out}


@pytest.fixture(scope="module")
def scanned(tmp_path_factory: pytest.TempPathFactory) -> tuple[L1Result, L2Result, SqliteGraphStore, Path]:
    root = tmp_path_factory.mktemp("taint") / "repo"
    shutil.copytree(FIXTURES / "taint-paths", root)
    l1, result, store = scan_and_check(root, tmp_path_factory.mktemp("w"), decide)
    return l1, result, store, root


def A(f: Finding) -> dict[str, Any]:
    return cast(dict[str, Any], f.attrs)


def by_route(result: L2Result) -> dict[str, Finding]:
    """The findings of the check, keyed by the route function that makes the dangerous call."""
    return {f.node_ids[0].split("#")[0].split("::")[-1]: f for f in result.findings if f.check_id == CHECK}


def found(scanned: tuple[L1Result, L2Result, SqliteGraphStore, Path]) -> dict[str, Finding]:
    return by_route(scanned[1])


def test_unsafe_calls_are_found_and_the_safe_ones_are_not(scanned: tuple[L1Result, L2Result, SqliteGraphStore, Path]) -> None:
    assert set(found(scanned)) == {"sql_bad", "sql_both", "shell_bad", "shell_list", "path_bad", "path_wrong", "path_validated"}
    # sql_ok binds the value as a parameter; path_cleaned runs it through a path sanitiser


def test_a_value_bound_as_a_sql_parameter_is_not_the_sql_text_but_one_reaching_both_is_reported(scanned: tuple[L1Result, L2Result, SqliteGraphStore, Path]) -> None:
    f = found(scanned)
    assert "sql_ok" not in f
    both = A(f["sql_both"])["arguments"]
    assert [a["position"] for a in both] == [0, 1]  # it reached the text and the parameter
    assert [a["position"] for a in A(f["sql_bad"])["arguments"]] == [0]


def test_a_sanitiser_for_the_right_danger_cleans_the_flow_and_one_for_another_danger_does_not(scanned: tuple[L1Result, L2Result, SqliteGraphStore, Path]) -> None:
    f = found(scanned)
    assert "path_cleaned" not in f
    wrong = f["path_wrong"]
    assert A(wrong)["status"] == "wrong_cleaner" and "cleaned for html but this call needs" in wrong.message
    assert A(wrong)["cleaners"] and A(wrong)["cleaners"][0].endswith("sanitise:escape_html")


def test_a_validator_that_stands_in_front_narrows_the_input_but_goes_to_the_judge(scanned: tuple[L1Result, L2Result, SqliteGraphStore, Path]) -> None:
    f = found(scanned)["path_validated"]
    assert A(f)["status"] == "validated_gate" and "narrows the input without saying what is allowed" in f.message
    assert A(f)["judge"]["verdict"] == "confirmed"


def test_the_pack_says_when_a_call_is_only_unsafe_in_one_form(scanned: tuple[L1Result, L2Result, SqliteGraphStore, Path]) -> None:
    f = found(scanned)
    assert A(f["shell_bad"])["unsafe_as_written"] == "triggered" and f["shell_bad"].severity == Severity.CRITICAL and "judge" not in A(f["shell_bad"])
    lst = f["shell_list"]
    assert A(lst)["unsafe_as_written"] == "not_triggered" and lst.severity == Severity.HIGH and "judge" in A(lst)  # no shell=True: one step down, and read by the judge


def test_definite_findings_need_no_judge_and_carry_the_path_and_a_hint(scanned: tuple[L1Result, L2Result, SqliteGraphStore, Path]) -> None:
    f = found(scanned)["sql_bad"]
    assert f.severity == Severity.HIGH and f.confidence == 0.8 and "judge" not in A(f) and f.fix_type == FixType.GUIDANCE and f.needs_verification
    steps = A(f)["path"]
    assert steps[0]["kind"] == "parameter" and steps[-1]["kind"] == "sink call" and A(f)["path_len"] == len(steps)
    assert "placeholders" in A(f)["fix"] and "request input (attacker)" in f.message
    assert {r["id"] for r in A(f)["references"]} >= {"A03", "CWE-89", "CWE-78", "CWE-22"}


def test_the_sink_decides_the_starting_severity(scanned: tuple[L1Result, L2Result, SqliteGraphStore, Path]) -> None:
    f = found(scanned)
    assert f["shell_bad"].severity == Severity.CRITICAL and f["path_bad"].severity == Severity.HIGH and f["sql_bad"].severity == Severity.HIGH


def test_finding_ids_do_not_move_when_lines_are_added_above(scanned: tuple[L1Result, L2Result, SqliteGraphStore, Path], tmp_path: Path) -> None:
    root = tmp_path / "repo"
    shutil.copytree(FIXTURES / "taint-paths", root)
    api = root / "app" / "api.py"
    api.write_text("# one\n# two\n# three\n" + api.read_text(encoding="utf-8"), encoding="utf-8")
    _, shifted, _ = scan_and_check(root, tmp_path / "w", decide)
    assert {k: f.id for k, f in by_route(shifted).items()} == {k: f.id for k, f in found(scanned).items()}


def test_the_judge_can_suppress_only_with_a_quote_from_the_code(scanned: tuple[L1Result, L2Result, SqliteGraphStore, Path]) -> None:
    _, _, store, root = scanned
    ok = run_l2(store, root, adapter=Scripted(judge_says("mitigated", "check_name(name)")), budget=Budget(), model="m", labelled=True)
    assert "path_validated" not in by_route(ok) and "sql_bad" in by_route(ok)  # a definite finding is never sent to the judge
    wrong = run_l2(store, root, adapter=Scripted(judge_says("mitigated", "not in the code")), budget=Budget(), model="m", labelled=True)
    assert "path_validated" in by_route(wrong)


# ------------------------------------------------------------------------------------ the engine


def spec(**params: Any) -> CheckSpec:
    base = next(s for s in load_catalogue() if s.id == CHECK)
    return base.model_copy(update={"params": {**base.params, **params}})


def sinks_of(scanned: tuple[L1Result, L2Result, SqliteGraphStore, Path], **params: Any) -> set[str]:
    _, _, store, root = scanned
    return {c.subject.split("#")[0].split("::")[-1] for c in run_taint(store, root, spec(**params)).candidates}


def test_only_the_named_sinks_and_trusts_count(scanned: tuple[L1Result, L2Result, SqliteGraphStore, Path]) -> None:
    assert sinks_of(scanned, sinks={"db_write": {"dangers": ["sql"], "severity": "high"}}) == {"sql_bad", "sql_both"}
    assert sinks_of(scanned, trusts=["external"]) == set()  # every flow here comes from a request


def test_a_call_whose_label_names_no_data_argument_counts_every_argument_and_is_judged(scanned: tuple[L1Result, L2Result, SqliteGraphStore, Path]) -> None:
    _, _, store, root = scanned
    sink = next(n for n in store.nodes() if n.id.endswith("sql_ok#db_write:Connection.execute"))
    store.upsert_node(sink.model_copy(update={"attrs": {**sink.attrs, "data_arguments": []}}))
    try:
        rows = {c.subject.split("#")[0].split("::")[-1]: c for c in run_taint(store, root, spec()).candidates}
        assert "sql_ok" in rows and rows["sql_ok"].judge is True and rows["sql_ok"].severity == Severity.MEDIUM  # one step down, read by the judge
    finally:
        store.upsert_node(sink)


# --------------------------------------------------------------------- the pack's unsafe-when rules


def call(**attrs: Any) -> Any:
    return node("c", NodeType.OPERATION).model_copy(update={"attrs": attrs})


def test_unsafe_as_written_reads_the_literal_arguments() -> None:
    always = [{"arg": "0", "when": "always", "why": "x"}]
    shell = [{"arg": "shell", "when": "true", "why": "x"}]
    assert unsafe_as_written(call()) == "none_declared" and unsafe_as_written(call(unsafe_args=always)) == "triggered"
    assert unsafe_as_written(call(unsafe_args=shell, arguments=[{"keyword": "shell", "kind": "literal", "value_type": "bool", "value": True}])) == "triggered"
    assert unsafe_as_written(call(unsafe_args=shell, arguments=[{"keyword": "shell", "kind": "literal", "value_type": "bool", "value": False}])) == "not_triggered"
    assert unsafe_as_written(call(unsafe_args=shell, arguments=[])) == "not_triggered"  # the default is safe
    assert unsafe_as_written(call(unsafe_args=shell, arguments=[{"keyword": "shell", "kind": "name"}])) == "unknown"  # a variable: not readable
    loader = [{"arg": "Loader", "when": "not", "values": ["SafeLoader"]}]
    assert unsafe_as_written(call(unsafe_args=loader, arguments=[])) == "triggered"  # no safe loader given
    assert unsafe_as_written(call(unsafe_args=loader, arguments=[{"keyword": "Loader", "kind": "literal", "value_type": "string", "value": "SafeLoader"}])) == "not_triggered"
    assert unsafe_as_written(call(unsafe_args=loader, arguments=[{"keyword": "Loader", "kind": "name"}])) == "unknown"


def test_a_local_files_text_reaching_a_write_is_not_reported_but_reaching_a_shell_still_is(tmp_path: Path) -> None:
    from tests.test_l2_checks import G
    from vibesecure.schema.graph import EdgeType

    g = G()
    g.node("s.mjs::walk#file_read", NodeType.OPERATION, "fs.readdirSync", file="s.mjs", operation="file_read")
    for name, op in (("w", "file_write"), ("x", "shell"), ("y", "file_write")):
        g.node(f"s.mjs::{name}#{op}", NodeType.OPERATION, f"call_{name}", file="s.mjs", line=3 + len(name), operation=op, data_arguments=["0"])
    for name, op, kind in (("w", "file_write", "file_content"), ("x", "shell", "file_content"), ("y", "file_write", "web_content")):
        g.edge("s.mjs::walk#file_read", f"s.mjs::{name}#{op}", EdgeType.PASSES_UNTRUSTED_TO, sink_operation=op, trust="external", kind=kind, path=[], path_len=1, arguments_reached=[{"position": 0}])
    found = {c.subject for c in run_taint(g.store, tmp_path, next(s for s in load_catalogue() if s.id == CHECK)).candidates}
    assert found == {"s.mjs::x#shell", "s.mjs::y#file_write"}
