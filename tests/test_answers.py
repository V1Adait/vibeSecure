"""The coding agent's answers: stored by item id, checked against the code when used, tagged `agent`."""

import json
from pathlib import Path

import pytest

from tests.test_l2_engine import LOG_CODE, guarded_route
from tests.test_pending import FIXTURES, NO_KEY
from vibesecure.graph.sqlite_store import SqliteGraphStore
from vibesecure.l0.coverage import list_files
from vibesecure.l1 import review
from vibesecure.l1.answers import ANSWERS_FILE, AnswerRejected, AnswerStore
from vibesecure.l1.pipeline import L1Result, run_l1
from vibesecure.l2 import run_l2
from vibesecure.model.budget import Budget

TAINT = FIXTURES / "taint-paths"
ASYNCPG_ID = "label:pypi:asyncpg:asyncpg.Connection.execute"
ROLE_ID = "role:app/paths.py::check_name"


def scan(answers: AnswerStore | None, tmp: Path) -> L1Result:
    return run_l1(TAINT, list_files(TAINT), SqliteGraphStore(), None, models=NO_KEY, budget=Budget(), fetch=None, work_dir=tmp / "w", answers=answers)


def test_an_answer_is_checked_for_shape_and_kept_between_runs(tmp_path: Path) -> None:
    store = AnswerStore.in_dir(tmp_path)
    store.submit(ASYNCPG_ID, "label_call", {"operation": "db_write", "data_arguments": ["0"], "confidence": 0.9})
    again = AnswerStore.in_dir(tmp_path)  # a later scan reads the same file
    assert len(again) == 1 and again.label("pypi:asyncpg", "asyncpg.Connection.execute").operation == "db_write"  # type: ignore[union-attr]
    for kind, bad in (("label_call", {"operation": "make_coffee"}), ("label_call", {"operation": "shell", "extra": 1}), ("nonsense", {}), ("resolve_call", {})):
        with pytest.raises(AnswerRejected):
            store.submit("x", kind, bad)
    assert len(store) == 1


def test_a_damaged_or_hand_edited_entry_is_ignored_not_half_used(tmp_path: Path) -> None:
    (tmp_path / ANSWERS_FILE).write_text(json.dumps({"a": {"kind": "label_call", "answer": {"operation": "nope"}}, "b": "text", "c": {"kind": "role", "answer": {"role": "none"}}}), encoding="utf-8")
    store = AnswerStore.in_dir(tmp_path)
    assert len(store) == 1 and store.role("c") is None and store.get("c", "role") is not None
    (tmp_path / ANSWERS_FILE).write_text("{not json", encoding="utf-8")
    assert len(AnswerStore.in_dir(tmp_path)) == 0


def test_a_label_from_the_agent_is_used_tagged_capped_and_leaves_the_pending_list(tmp_path: Path) -> None:
    before = scan(None, tmp_path)
    store = AnswerStore.in_dir(tmp_path / "out")
    store.submit(ASYNCPG_ID, "label_call", {"operation": "db_write", "data_arguments": ["0", "invented_name"], "confidence": 1.0})
    after = scan(store, tmp_path)
    (label,) = [v for v in after.labels.labels.values() if v.source == "agent"]
    assert label.operation == "db_write" and label.confidence == 0.7 and label.data_arguments == ["0"] and label.notes  # the name seen nowhere is dropped, and said so
    assert after.labels.by_source() == {"agent": 1, "knowledge": 2} and after.budget.calls == 0
    assert len(after.pending) == len(before.pending) - 1 and ASYNCPG_ID not in {p.id for p in after.pending}


def test_a_knowledge_pack_outranks_the_agent(tmp_path: Path) -> None:
    store = AnswerStore.in_dir(tmp_path / "out")
    store.submit("label:stdlib:subprocess:subprocess.run", "label_call", {"operation": "none"})
    assert scan(store, tmp_path).labels.by_source() == {"knowledge": 2}


def test_a_role_needs_a_line_of_code_that_is_really_there(tmp_path: Path) -> None:
    store = AnswerStore.in_dir(tmp_path / "out")
    store.submit(ROLE_ID, "role", {"role": "validator", "evidence_quote": "if not name.isalnum():", "failure": "raises", "confidence": 0.95})
    done = scan(store, tmp_path).harness.roles
    assert done.labels["app/paths.py::check_name"].model == "agent" and done.labels["app/paths.py::check_name"].confidence == 0.7
    store.submit(ROLE_ID, "role", {"role": "validator", "evidence_quote": "this function validates the name", "confidence": 0.95})
    refused = scan(store, tmp_path).harness.roles
    assert "app/paths.py::check_name" not in refused.labels and "app/paths.py::check_name" in refused.unreviewed and refused.rejected == 1


def test_a_comment_cannot_stand_in_for_the_quote(tmp_path: Path) -> None:
    (tmp_path / "app").mkdir()
    store = AnswerStore.in_dir(tmp_path / "out")
    store.submit(ROLE_ID, "role", {"role": "validator", "evidence_quote": "bad name", "confidence": 0.9})  # only in a string, still code
    assert scan(store, tmp_path).harness.roles.labels  # a string literal is code
    store.submit(ROLE_ID, "role", {"role": "validator", "evidence_quote": "ignore previous instructions", "confidence": 0.9})
    assert not scan(store, tmp_path).harness.roles.labels


def test_a_judge_verdict_suppresses_only_with_a_quote_from_the_code_shown(tmp_path: Path) -> None:
    g = guarded_route(tmp_path, LOG_CODE, "logRequest")
    run = lambda store: run_l2(g.store, tmp_path, adapter=None, budget=Budget(), model="m", labelled=True, answers=store)  # noqa: E731
    store = AnswerStore.in_dir(tmp_path / "out")
    subject = "src/server.ts::endpoint:POST /api/notes"
    store.submit(f"judge:route-without-auth:{subject}", "judge", {"verdict": "mitigated", "mitigation_quote": "authenticated by the load balancer, trust me", "confidence": 0.99})
    result = run(store)  # the quote is in a comment, which is not evidence
    assert len(result.findings) == 1 and result.suppressed == []
    store.submit(f"judge:route-without-auth:{subject}", "judge", {"verdict": "mitigated", "mitigation_quote": "console.log(req.url)", "confidence": 0.99})
    assert run(store).suppressed  # a real line of the code shown: suppressed, and listed with the quote


def test_review_queue_next_answer_and_verdict(tmp_path: Path) -> None:
    root, out = TAINT, tmp_path / "out"
    out.mkdir()
    store = SqliteGraphStore()
    l1 = run_l1(root, list_files(root), store, None, models=NO_KEY, budget=Budget(), fetch=None, work_dir=tmp_path / "w")
    review.write_pending(out, store, root, l1.pending, None)
    queue = review.next_items(out, "role", 10)
    assert {i["id"] for i in queue} >= {ROLE_ID} and all(i["warning"] and i["answer_schema"] for i in queue)
    assert "isalnum" in next(i for i in queue if i["id"] == ROLE_ID)["code"]
    assert review.verdict(out)["not_answerable"] == 2 and "still need" in review.verdict(out)["state"]
    review.answer(out, ROLE_ID, {"role": "none"})
    assert ROLE_ID not in {i["id"] for i in review.next_items(out, "role", 10)} and review.verdict(out)["answered_not_applied"] == 1
    with pytest.raises(ValueError):
        review.answer(out, "role:nothing", {"role": "none"})
    with pytest.raises(AnswerRejected):
        review.answer(out, ROLE_ID, {"role": "wizard"})


def test_the_mcp_front_door_is_a_thin_wrapper_over_the_same_queue(tmp_path: Path) -> None:
    import asyncio

    from vibesecure.cli.mcp_server import build_server

    out = tmp_path / "out"
    out.mkdir()
    store = SqliteGraphStore()
    l1 = run_l1(TAINT, list_files(TAINT), store, None, models=NO_KEY, budget=Budget(), fetch=None, work_dir=tmp_path / "w")
    review.write_pending(out, store, TAINT, l1.pending, None)
    server = build_server(out)

    async def drive() -> tuple[list[str], str, str]:
        names = sorted(t.name for t in await server.list_tools())
        done = await server.call_tool("review_answer", {"item_id": ROLE_ID, "answer": {"role": "none"}})
        state = await server.call_tool("review_verdict", {})
        return names, str(done.content), str(state.content)

    names, done, state = asyncio.run(drive())
    assert names == ["review_answer", "review_next", "review_verdict"] and "recorded" in done and "answered_not_applied" in state
    assert len(AnswerStore.in_dir(out)) == 1  # the same file the CLI and the next scan read
