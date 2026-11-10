"""The path ledger: every way in -> dangerous operation path gets one state and its properties (coverage decision 1)."""

import shutil
from pathlib import Path

import pytest

from tests.test_l2_engine import FIXTURES, scan_and_check, scripted
from tests.test_taint import decide
from vibesecure.graph.sqlite_store import SqliteGraphStore
from vibesecure.l0.coverage import CoverageReport
from vibesecure.l0.scan import L0Result
from vibesecure.l1.gaps import UNRESOLVED_CALL, Gap
from vibesecure.l1.answers import AnswerStore, PathAnswer
from vibesecure.l1.pending import PendingItem
from vibesecure.l1.pipeline import L1Result
from vibesecure.l1.review import answer, next_items, write_pending
from vibesecure.l1.untrusted import code_without_comments
from vibesecure.l2 import L2Result
from vibesecure.l2.path_review import check_path_answer, code_for, plain_from_shown, report_paths
from vibesecure.l2.paths import PathLedger, PathRecord, account_paths, path_id
from vibesecure.report.verdict import INCOMPLETE, NO_ISSUES, combined_verdict
from vibesecure.schema.evidence import Evidence, ResolvedBy
from vibesecure.schema.graph import Edge, EdgeType, Node, NodeType


Scanned = tuple[L1Result, L2Result, SqliteGraphStore, Path]


@pytest.fixture(scope="module")
def scanned(tmp_path_factory: pytest.TempPathFactory) -> Scanned:
    root = tmp_path_factory.mktemp("paths") / "repo"
    shutil.copytree(FIXTURES / "taint-paths", root)
    l1, result, store = scan_and_check(root, tmp_path_factory.mktemp("w"), decide)
    return l1, result, store, root


@pytest.fixture(scope="module")
def ledger(scanned: Scanned) -> tuple[PathLedger, SqliteGraphStore]:
    l1, result, store, root = scanned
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
    assert [i.id for i in ledger.pending if i.kind == "resolve_call"] == ["resolve:worker.py::Worker.tick:self.jobs[name].run_job"]  # the key the call resolver reads
    assert {i.subject for i in ledger.pending if i.kind == "review_path"} == {rec["shell"].operation_node, rec["file_write"].operation_node}  # reviewed as if reachable
    assert rec["file_write"].state == "unreviewed" and "no known way in" in rec["file_write"].reason  # listed, never read as safe
    assert store.get_node("app.py::helper#file_write:x").attrs["coverage"]["state"] == "unreviewed"  # type: ignore[union-attr,index,call-overload]
    store.close()


def test_open_high_or_critical_paths_keep_a_clean_scan_from_saying_no_issues_found(tmp_path: Path) -> None:
    l0 = L0Result(findings=[], runs=[], coverage=CoverageReport(files=[], languages=[]), raw=[])
    assert combined_verdict(l0, L2Result()).status == NO_ISSUES
    verdict = combined_verdict(l0, L2Result(), open_paths=3)
    assert verdict.status == INCOMPLETE and "3 high, critical or unrated path(s)" in verdict.text


# ------------------------------------------------------------------ step 2: path reviews and refutations

SHELL_QUOTES = ["async def shell_bad(folder: str):", 'subprocess.run(f"ls {folder}", shell=True)']
CLAIM: dict[str, object] = {"verdict": "vulnerable", "mechanism": "folder is put into a shell command line", "step_quotes": SHELL_QUOTES,
                            "gain": "SECRET-REASONING run any command", "confidence": 0.9}  # fmt: skip


def ledger_now(scanned: Scanned) -> PathLedger:
    l1, result, store, root = scanned
    return account_paths(store, root, l1.ledger.gaps, result.verdicts)


def _review(scanned: Scanned, tmp: Path, given: dict[tuple[str, str], dict[str, object]]) -> tuple[PathLedger, L2Result]:
    """Account the paths again with the given answers (keyed by the function making the call and the item kind)."""
    l1, result, store, root = scanned
    answers = AnswerStore(tmp / "answers.json")
    ids = {p.operation_node.split("::")[-1].split("#")[0]: p.id for p in ledger_now(scanned).paths if p.source}
    for (fn, kind), raw in given.items():
        answers.submit(f"{'review' if kind == 'review_path' else 'refute'}:{ids[fn]}", kind, raw)
    l2 = L2Result(findings=list(result.findings))
    led = account_paths(store, root, l1.ledger.gaps, result.verdicts, answers=answers)
    report_paths(led, store, l2)
    return led, l2


def test_every_unreviewed_path_gets_one_item_that_stands_alone(ledger: tuple[PathLedger, SqliteGraphStore]) -> None:
    items = {i.subject: i for i in ledger[0].pending if i.kind == "review_path"}
    paths = by_function(ledger[0])
    item = items[paths["shell_bad"].operation_node]
    assert item.id == f"review:{paths['shell_bad'].id}" and item.spans and item.severity == "critical"
    assert "1. designed_feature" in item.detail and "Severity set by code: critical" in item.detail
    assert paths["path_cleaned"].operation_node not in items  # a ruled-out path is not asked about
    assert [i.severity for i in ledger[0].pending if i.kind == "review_path"][0] == "critical"  # most severe first


def test_a_claim_counts_only_with_every_step_quoted_from_the_code_and_comments_are_not_evidence() -> None:
    code = code_without_comments("def f(x):\n    # validate(x) is done by the gateway\n    run(x)\n")
    ok = PathAnswer(verdict="vulnerable", mechanism="x reaches run", step_quotes=["def f(x):", "run(x)"])
    assert check_path_answer(ok, code, ["app.py"])[0] == "vulnerable"
    invented = PathAnswer(verdict="vulnerable", mechanism="x", step_quotes=["os.system(x)"])
    assert check_path_answer(invented, code, ["app.py"])[0] == "rejected"
    from_comment = PathAnswer(verdict="not_vulnerable", defence="stops_it", defence_quote="validate(x) is done by the gateway")
    assert check_path_answer(from_comment, code, ["app.py"])[0] == "rejected"
    assert check_path_answer(PathAnswer(verdict="not_vulnerable", defence="stops_it"), code, ["app.py"])[0] == "rejected"
    tests_only = PathAnswer(verdict="not_vulnerable", reachable_in_production=False)
    assert check_path_answer(tests_only, code, ["tests/test_app.py"])[0] == "not_vulnerable"
    assert check_path_answer(tests_only, code, ["app.py"])[0] == "rejected"


def test_a_critical_claim_waits_for_a_refutation_item_that_carries_the_claim_but_not_the_reasoning(scanned: Scanned, tmp_path: Path) -> None:
    led, l2 = _review(scanned, tmp_path, {("shell_bad", "review_path"): CLAIM})
    rec = by_function(led)["shell_bad"]
    assert rec.state == "reviewed" and rec.outcome == "awaiting_refutation" and rec in led.open
    refute = next(i for i in led.pending if i.kind == "refute")
    assert refute.id == f"refute:{rec.id}" and "folder is put into a shell command line" in refute.detail
    assert "SECRET-REASONING" not in refute.detail  # none of the first answer's reasoning
    assert not any(f.attrs.get("path_reviews") for f in l2.findings)  # not reported before the refutation


def test_a_failed_refutation_confirms_the_claim_and_joins_the_checks_finding_on_the_same_call(scanned: Scanned, tmp_path: Path) -> None:
    led, l2 = _review(scanned, tmp_path, {("shell_bad", "review_path"): CLAIM, ("shell_bad", "refute"): {"refuted": False}})
    rec = by_function(led)["shell_bad"]
    assert rec.outcome == "confirmed" and rec not in led.open
    joined = [f for f in l2.findings if f.node_ids[0] == rec.operation_node and f.check_id == "untrusted-input-to-dangerous-call"]
    assert len(joined) == 1 and joined[0].attrs["path_reviews"][0]["path"] == rec.id  # type: ignore[index,call-overload]


def test_a_refutation_needs_quoted_code_that_stops_it(scanned: Scanned, tmp_path: Path) -> None:
    led, _ = _review(scanned, tmp_path, {("shell_bad", "review_path"): CLAIM, ("shell_bad", "refute"): {"refuted": True, "stopping_quote": "if is_safe(folder):"}})
    rec = by_function(led)["shell_bad"]
    assert rec.outcome == "awaiting_refutation" and "refutation was rejected" in rec.reason
    quoted = {"refuted": True, "stopping_quote": 'subprocess.run(f"ls {folder}", shell=True)'}
    led, _ = _review(scanned, tmp_path, {("shell_bad", "review_path"): CLAIM, ("shell_bad", "refute"): quoted})
    rec = by_function(led)["shell_bad"]
    assert rec.outcome == "suppressed" and rec.quote


def test_a_rejected_review_is_asked_again_with_the_reason(scanned: Scanned, tmp_path: Path) -> None:
    led, _ = _review(scanned, tmp_path, {("shell_bad", "review_path"): {**CLAIM, "step_quotes": ["os.system(folder)"]}})
    rec = by_function(led)["shell_bad"]
    assert rec.state == "unreviewed" and "rejected" in rec.reason
    item = next(i for i in led.pending if i.id == f"review:{rec.id}")
    assert item.rejected and "not in the code shown" in item.rejected


def test_answering_a_critical_path_queues_its_refutation_without_a_new_scan(scanned: Scanned, tmp_path: Path) -> None:
    _, _, store, root = scanned
    led = ledger_now(scanned)
    shell = by_function(led)["shell_bad"]
    item = next(i for i in led.pending if i.id == f"review:{shell.id}")
    out = tmp_path / "out"
    out.mkdir()
    write_pending(out, store, root, [item], None)
    assert "refute item" in answer(out, item.id, CLAIM, cache_dir=tmp_path / "cache")
    queued = next_items(out, kind="refute")
    assert queued and queued[0]["id"] == f"refute:{shell.id}" and "SECRET-REASONING" not in queued[0]["detail"]


# ------------------------------------------------------------------ defences outside the path: gates and asked-for code (option C)

GATES_AGENT = scripted([("APIRouter.post", "route", False, [])], {"fastapi": "http_server"})


@pytest.fixture(scope="module")
def gated(tmp_path_factory: pytest.TempPathFactory) -> Scanned:
    root = tmp_path_factory.mktemp("gates") / "repo"
    shutil.copytree(FIXTURES / "path-gates", root)
    l1, result, store = scan_and_check(root, tmp_path_factory.mktemp("gw"), GATES_AGENT)
    return l1, result, store, root


def _account(scanned: Scanned, answers: AnswerStore | None = None) -> dict[str, PathRecord]:
    l1, result, store, root = scanned
    return by_function(account_paths(store, root, l1.ledger.gaps, result.verdicts, answers=answers))


def _function(scanned: Scanned, name: str) -> str:
    return next(n.id for n in scanned[2].nodes(NodeType.FUNCTION) if n.id.endswith(f"::{name}"))


def _item(scanned: Scanned, answers: AnswerStore, fn: str) -> PendingItem:
    l1, result, store, root = scanned
    led = account_paths(store, root, l1.ledger.gaps, result.verdicts, answers=answers)
    return next(i for i in led.pending if i.kind == "review_path" and i.subject == by_function(led)[fn].operation_node)


def test_a_route_dependency_is_shown_as_a_gate_and_a_defence_quoted_from_it_counts_only_on_its_route(gated: Scanned, tmp_path: Path) -> None:
    paths = _account(gated)
    admin, logged = paths["run_admin"], paths["run_logged"]
    assert any(f == "app/auth.py" and kind == "gate" for f, _, _, kind, _ in admin.gates)
    shown, code = code_for(gated[3], admin.spans, None, admin.gates)
    assert "G1 | gate, runs before the operation" in shown and "status_code=403" in code.gate
    answers = AnswerStore(tmp_path / "answers.json")
    stops = {"verdict": "not_vulnerable", "defence": "stops_it", "defence_quote": "raise HTTPException(status_code=403)"}
    answers.submit(f"review:{admin.id}", "review_path", stops)
    answers.submit(f"review:{logged.id}", "review_path", stops)
    after = _account(gated, answers)
    assert after["run_admin"].outcome == "not_vulnerable" and after["run_admin"].quote
    assert after["run_logged"].state == "unreviewed" and "rejected" in after["run_logged"].reason  # not on that route


def test_a_minion_can_ask_for_a_check_called_before_the_operation_and_its_code_then_counts(gated: Scanned, tmp_path: Path) -> None:
    token = _account(gated)["run_token"]
    verify = _function(gated, "verify_token")
    assert verify in token.before  # called before the shell call
    assert "Functions on the path:" in _item(gated, AnswerStore(tmp_path / "a0.json"), "run_token").detail
    answers = AnswerStore(tmp_path / "answers.json")
    answers.submit(f"review:{token.id}", "review_path", {"verdict": "unclear", "need_code": [verify]})
    item = _item(gated, answers, "run_token")
    assert "the code you asked for is shown" in item.rejected and any(g[3] == "gate" and verify in g[4] for g in item.gates)
    # The next answer replaces the first; the code it asked for stays shown, so a quote from it is found.
    answers.submit(f"review:{token.id}", "review_path", {"verdict": "not_vulnerable", "defence": "stops_it", "defence_quote": "raise HTTPException(status_code=401)"})
    assert _account(gated, answers)["run_token"].outcome == "not_vulnerable"


def test_asked_for_code_that_runs_after_the_operation_is_context_only_and_an_unknown_id_is_named(gated: Scanned, tmp_path: Path) -> None:
    logged = _account(gated)["run_logged"]
    after_it = _function(gated, "log_request")
    assert after_it not in logged.before  # called only after the shell call
    answers = AnswerStore(tmp_path / "answers.json")
    answers.submit(f"review:{logged.id}", "review_path", {"verdict": "unclear", "need_code": [after_it, "app/auth.py::no_such_check"]})
    item = _item(gated, answers, "run_logged")
    assert [g[3] for g in item.gates if after_it in g[4]] == ["context"]
    assert "no function has the id(s) app/auth.py::no_such_check" in item.rejected
    answers.submit(f"review:{logged.id}", "review_path", {"verdict": "not_vulnerable", "defence": "stops_it", "defence_quote": "raise HTTPException(status_code=401)"})
    assert "rejected" in _account(gated, answers)["run_logged"].reason  # a context block is never evidence


def test_the_queue_keeps_path_gate_and_context_code_apart() -> None:
    shown = "A | a.py:1-1\n   1 | run(x)\n\nG1 | gate, runs before the operation (x) | b.py:1-1\n   1 | check(x)\n\nC1 | context only, not evidence (y) | c.py:1-1\n   1 | allow(x)"
    code = plain_from_shown(shown)
    assert "run(x)" in code.path and "check(x)" in code.gate and "allow(x)" not in code.path + code.gate
    stops = PathAnswer(verdict="not_vulnerable", defence="stops_it", defence_quote="check(x)")
    assert check_path_answer(stops, code, ["a.py"])[0] == "not_vulnerable"
    assert check_path_answer(stops.model_copy(update={"defence_quote": "allow(x)"}), code, ["a.py"])[0] == "rejected"
    claim = PathAnswer(verdict="vulnerable", mechanism="x runs", step_quotes=["check(x)"])
    assert check_path_answer(claim, code, ["a.py"])[0] == "rejected"  # a step of the path must be quoted from the path itself


# ------------------------------------------------------------------------------------ like paths are asked once


def _like_repo(tmp_path: Path, n: int = 7) -> tuple[SqliteGraphStore, list[str]]:
    """`n` functions that each run the same shell call with no known way in; the last one checks its input first."""
    lines, ops = [], []
    store = SqliteGraphStore(tmp_path / "g.db")
    for k in range(n):
        first = len(lines) + 1
        body = ["    if cmd not in ALLOWED:", "        raise ValueError(cmd)"] if k == n - 1 else [f"    note = {k}"]
        lines += [f"def job{k}(cmd):", *body, "    subprocess.run(cmd, shell=True)", ""]
        fid, ev = f"app.py::job{k}", Evidence(file="app.py", start_line=first, end_line=len(lines) - 1, extraction_method="t")
        store.upsert_node(Node(id=fid, type=NodeType.FUNCTION, name=fid, evidence=ev, confidence=1.0, resolved_by=ResolvedBy.STATIC))
        oid = f"{fid}#shell:subprocess.run"
        store.upsert_node(Node(id=oid, type=NodeType.OPERATION, name="shell", evidence=ev, confidence=1.0, resolved_by=ResolvedBy.STATIC, attrs={"operation": "shell"}))
        store.upsert_edge(Edge(source=fid, target=oid, type=EdgeType.INVOKES, evidence=ev, confidence=1.0, resolved_by=ResolvedBy.STATIC, attrs={"operation": "shell"}))
        ops.append(oid)
    (tmp_path / "app.py").write_text("\n".join(lines) + "\n", encoding="utf-8")
    return store, ops


def test_a_large_family_of_like_paths_is_asked_twice_and_an_answer_is_taken_only_where_its_quotes_are_found(tmp_path: Path) -> None:
    store, ops = _like_repo(tmp_path)
    first = account_paths(store, tmp_path, [], {})
    asked = [i for i in first.pending if i.kind == "review_path"]
    assert len(asked) == 2 and len(first.paths) == 7  # two of seven; the other five wait, still unreviewed
    held = [p for p in first.paths if p.operation_node not in {i.subject for i in asked}]
    assert all(p.state == "unreviewed" and "not asked yet" in p.reason for p in held) and len(first.open) == 7
    answers = AnswerStore(tmp_path / "a.json")
    safe = {"verdict": "not_vulnerable", "defence": "stops_it", "defence_quote": "if cmd not in ALLOWED:", "confidence": 0.9}
    answers.submit(asked[0].id, "review_path", {"verdict": "vulnerable", "mechanism": "cmd goes to a shell", "step_quotes": ["subprocess.run(cmd, shell=True)"], "gain": "any command"})
    second = account_paths(store, tmp_path, [], {}, answers=answers)
    by_op = {p.operation_node: p for p in second.paths}
    assert sum(1 for p in second.paths if p.claim.get("like") == asked[0].id.removeprefix("review:")) == 6  # the quote is in every one of them
    assert all(p.outcome == "awaiting_refutation" for p in second.paths)  # a claim taken from a like path is refuted like any other
    assert [i.kind for i in second.pending] == ["refute"]  # one refutation, for the path that was asked
    # A defence quoted on the guarded path is found in that path's code only: nobody else is closed by it.
    guarded = by_op[ops[-1]]
    only_safe = AnswerStore(tmp_path / "b.json")
    only_safe.submit(f"review:{guarded.id}", "review_path", safe)
    third = account_paths(store, tmp_path, [], {}, answers=only_safe)
    closed = [p for p in third.paths if p.outcome == "not_vulnerable"]
    assert [p.operation_node for p in closed] == [ops[-1]] and len([i for i in third.pending if i.kind == "review_path"]) == 2
    store.close()


def test_a_small_family_is_asked_whole(tmp_path: Path) -> None:
    store, _ = _like_repo(tmp_path, n=4)
    assert len([i for i in account_paths(store, tmp_path, [], {}).pending if i.kind == "review_path"]) == 4
    store.close()
