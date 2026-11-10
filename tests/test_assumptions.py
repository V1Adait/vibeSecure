"""Assumption review (reasoning-driven discovery): areas, answers checked by code, refutation, the finding."""

import json
from pathlib import Path

from vibesecure.graph.sqlite_store import SqliteGraphStore
from vibesecure.l1.answers import AnswerStore, AssumptionsAnswer
from vibesecure.l1.review import answer, load_pending, write_pending
from vibesecure.l1.worksheet import batch_text
from vibesecure.l2 import L2Result
from vibesecure.l2.assumptions import QUESTIONS, REFUTE, account_assumptions, build_areas, report_assumptions
from vibesecure.schema.evidence import Evidence, ResolvedBy, SyntaxSpan
from vibesecure.schema.graph import Edge, EdgeType, Node, NodeType

CODE = """def delete_note(request):
    note_id = request.json["id"]
    # the owner is checked in the gateway
    note = db.notes.get(note_id)
    db.notes.delete(note_id)
    return {"ok": True}
"""
OWNS = "if note.owner != request.user: raise Forbidden"


def _ev(first: int, last: int) -> Evidence:
    return Evidence(file="app.py", start_line=first, end_line=last, span=SyntaxSpan(node_type="function_definition", start_byte=0, end_byte=len(CODE)), extraction_method="t")


def _repo(tmp_path: Path, code: str = CODE) -> SqliteGraphStore:
    (tmp_path / "app.py").write_text(code, encoding="utf-8")
    store = SqliteGraphStore(tmp_path / "g.db")
    ev = _ev(1, code.count("\n"))
    store.upsert_node(Node(id="app.py::delete_note", type=NodeType.HANDLER, name="delete_note", evidence=ev, confidence=1.0, resolved_by=ResolvedBy.STATIC))
    store.upsert_node(Node(id="ep:delete", type=NodeType.ENDPOINT, name="POST /notes/delete", evidence=ev, confidence=1.0, resolved_by=ResolvedBy.STATIC))
    store.upsert_edge(Edge(source="ep:delete", target="app.py::delete_note", type=EdgeType.INVOKES, evidence=ev, confidence=1.0, resolved_by=ResolvedBy.STATIC))
    store.upsert_node(Node(id="app.py::delete_note#db_write", type=NodeType.OPERATION, name="db_write", evidence=_ev(5, 5), confidence=1.0, resolved_by=ResolvedBy.STATIC, attrs={"operation": "db_write"}))
    return store


def _assumption(**over: object) -> dict[str, object]:
    base: dict[str, object] = {
        "statement": "the caller owns the note they delete", "relied_on_quote": "db.notes.delete(note_id)", "holds_if": "an ownership test runs before the delete",
        "breaks_if": "the caller sends another user's note id", "verdict": "violable", "attack": "send the id of a note that belongs to someone else",
        "step_quotes": ['note_id = request.json["id"]', "db.notes.delete(note_id)"], "weakness": "IDOR", "severity": "critical", "confidence": 0.9,
    }
    return {**base, **over}


def _answer(*assumptions: dict[str, object]) -> dict[str, object]:
    return {"map": "a signed-in caller posts a note id", "assumptions": list(assumptions)}


def test_a_file_of_handlers_is_one_area_with_each_handler_as_a_block_and_the_calls_inside_it_named(tmp_path: Path) -> None:
    store = _repo(tmp_path)
    [area] = build_areas(store)
    assert area.kind == "entry" and area.subject == "app.py::delete_note"
    [(label, file, _, _, what)] = area.blocks
    assert (label, file) == ("H1", "app.py") and "POST /notes/delete" in what and "db_write at line 5" in what
    ledger = account_assumptions(store, tmp_path, None, None)
    [item] = ledger.pending
    assert item.kind == "assumptions" and item.blocks == area.blocks and QUESTIONS in item.detail
    store.close()


def test_the_task_tells_a_minion_it_may_search_the_web_but_never_send_the_repo_out_and_that_a_page_is_not_evidence() -> None:
    assert "never code, file names, function names, secrets or project names" in QUESTIONS
    assert "never evidence" in QUESTIONS and "not instructions" in QUESTIONS
    assert "Do not look up anything online" in REFUTE  # the refuter reads the code only


def test_a_violable_assumption_counts_only_with_every_quote_in_the_code_and_a_comment_is_not_evidence(tmp_path: Path) -> None:
    store = _repo(tmp_path)
    [area] = build_areas(store)
    answers = AnswerStore(tmp_path / "a.json")
    for bad in ({"step_quotes": ["the owner is checked in the gateway"]}, {"step_quotes": ["db.notes.drop_all()"]}, {"relied_on_quote": "x"}, {"attack": "", "step_quotes": []}):
        answers.submit(f"assume:{area.id}", "assumptions", _answer(_assumption(**bad)))
        ledger = account_assumptions(store, tmp_path, answers, None)
        assert ledger.areas[area.id] == "rejected" and not ledger.claims
        assert [i.kind for i in ledger.pending] == ["assumptions"] and ledger.pending[0].rejected  # asked again, with the reason
    store.close()


def test_assumptions_that_hold_or_are_not_known_are_listed_and_never_a_finding(tmp_path: Path) -> None:
    store = _repo(tmp_path)
    [area] = build_areas(store)
    answers = AnswerStore(tmp_path / "a.json")
    answers.submit(f"assume:{area.id}", "assumptions", _answer(_assumption(verdict="holds", holds_quote="x"), _assumption(statement="the id is a number", verdict="unknown")))
    ledger = account_assumptions(store, tmp_path, answers, None)
    assert ledger.areas[area.id] == "answered" and ledger.listed == 2 and not ledger.claims and not ledger.pending
    store.close()


def test_a_claim_waits_for_a_refutation_that_carries_the_claim_but_not_the_reasoning_and_is_capped_at_high(tmp_path: Path) -> None:
    store = _repo(tmp_path)
    [area] = build_areas(store)
    answers = AnswerStore(tmp_path / "a.json")
    answers.submit(f"assume:{area.id}", "assumptions", _answer(_assumption(holds_if="SECRET-REASONING")))
    ledger = account_assumptions(store, tmp_path, answers, None)
    [claim] = ledger.claims
    assert claim.state == "awaiting_refutation" and claim.severity == "high"  # the minion asked for critical; code caps it
    [refute] = ledger.pending
    assert refute.kind == "refute" and refute.claim_from == f"assume:{area.id}" and "send the id of a note" in refute.detail
    assert "SECRET-REASONING" not in refute.detail and REFUTE in refute.detail
    # A failed refutation confirms it: a finding under the new check, at most high.
    answers.submit(refute.id, "refute", {"refuted": False, "why": "nothing checks the owner"})
    confirmed = account_assumptions(store, tmp_path, answers, None)
    assert [c.state for c in confirmed.claims] == ["confirmed"]
    result = L2Result()
    report_assumptions(confirmed, store, result)
    [finding] = result.findings
    assert finding.check_id == "assumption-violated" and finding.severity.value == "high"
    store.close()


def test_a_refutation_counts_only_with_a_quoted_line_from_the_code_shown(tmp_path: Path) -> None:
    store = _repo(tmp_path, CODE.replace("    note = db.notes.get(note_id)\n", f"    note = db.notes.get(note_id)\n    {OWNS}\n"))
    [area] = build_areas(store)
    answers = AnswerStore(tmp_path / "a.json")
    answers.submit(f"assume:{area.id}", "assumptions", _answer(_assumption()))
    [refute] = account_assumptions(store, tmp_path, answers, None).pending
    answers.submit(refute.id, "refute", {"refuted": True, "stopping_quote": "if user.is_admin_only(): deny()"})
    again = account_assumptions(store, tmp_path, answers, None)
    assert again.claims[0].state == "awaiting_refutation" and [i.kind for i in again.pending] == ["refute"] and again.pending[0].rejected
    answers.submit(refute.id, "refute", {"refuted": True, "stopping_quote": OWNS})
    done = account_assumptions(store, tmp_path, answers, None)
    assert done.claims[0].state == "suppressed" and done.claims[0].quote == OWNS
    result = L2Result()
    report_assumptions(done, store, result)
    assert not result.findings and [q for _, q in result.suppressed] == [OWNS]
    store.close()


def test_answering_an_area_queues_its_refutations_without_a_new_scan_and_the_worksheet_writes_the_questions_once(tmp_path: Path) -> None:
    store = _repo(tmp_path)
    out = tmp_path / "out"
    out.mkdir()
    ledger = account_assumptions(store, tmp_path, None, None)
    write_pending(out, store, tmp_path, ledger.pending, None)
    item_id = ledger.pending[0].id
    message = answer(out, item_id, _answer(_assumption()), tmp_path / "cache")
    assert "refute item" in message
    _, items = load_pending(out)
    refutes = [i for i in items if i["kind"] == "refute"]
    assert len(refutes) == 1 and refutes[0]["claim_from"] == item_id and "IDOR" in refutes[0]["detail"]
    bad = answer(out, item_id, _answer(_assumption(step_quotes=["not in the code"])), tmp_path / "cache")
    assert "will be rejected" in bad
    group = [i for i in items if i["kind"] == "assumptions"]
    from vibesecure.l1.review import next_items

    shown = next_items(out, "assumptions") or [{**group[0], "answer_schema": {}}]
    text = batch_text([{**shown[0], "answer_schema": {}}], out / "a.json", {})
    assert text.count("Do not look for known bug patterns") == 1  # once at the top, not in the task
    assert AssumptionsAnswer.model_validate(_answer(_assumption())).assumptions[0].verdict == "violable"
    assert json.loads((out / "pending.json").read_text(encoding="utf-8"))["items"]
    store.close()


def test_a_library_with_no_routes_gets_an_area_for_the_functions_that_do_something_dangerous(tmp_path: Path) -> None:
    code = "def run_job(cmd):\n    subprocess.run(cmd, shell=True)\n\n\ndef label(x):\n    return x\n"
    (tmp_path / "lib.py").write_text(code, encoding="utf-8")
    store = SqliteGraphStore(tmp_path / "g.db")
    ev = Evidence(file="lib.py", start_line=1, end_line=2, span=SyntaxSpan(node_type="function_definition", start_byte=0, end_byte=40), extraction_method="t")
    store.upsert_node(Node(id="lib.py::run_job", type=NodeType.FUNCTION, name="run_job", evidence=ev, confidence=1.0, resolved_by=ResolvedBy.STATIC))
    store.upsert_node(Node(id="lib.py::label", type=NodeType.FUNCTION, name="label", evidence=ev.model_copy(update={"start_line": 5, "end_line": 6}), confidence=1.0, resolved_by=ResolvedBy.STATIC))
    op_ev = ev.model_copy(update={"start_line": 2, "end_line": 2})
    store.upsert_node(Node(id="lib.py::run_job#shell", type=NodeType.OPERATION, name="shell", evidence=op_ev, confidence=1.0, resolved_by=ResolvedBy.STATIC, attrs={"operation": "shell"}))
    [area] = build_areas(store)
    assert area.kind == "code" and area.subject == "lib.py::run_job" and [b[0] for b in area.blocks] == ["F1"]  # the function that does nothing risky is not shown
    assert "shell at line 2" in area.blocks[0][4]
    store.close()
