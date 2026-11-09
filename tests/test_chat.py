import json
import sqlite3
from collections.abc import Iterator
from pathlib import Path

import pytest

from vibesecure.cli import chat_context, chat_model, chats
from vibesecure.cli.chat_model import estimate_tokens


def make_scan(root: Path) -> Path:
    out = root / "out"
    out.mkdir()
    findings = [
        {"id": "f1", "check_id": "c.idor", "severity": "high", "title": "Route reads any order", "message": "No ownership check.", "evidence": {"file": "app/orders.py", "start_line": 12}, "source_tool": "vibesecure"},
        {"id": "f2", "check_id": "secret", "severity": "critical", "title": "Key in code", "message": "sk-live-SECRETVALUE123", "evidence": {"file": "config.py", "start_line": 3}, "source_tool": "gitleaks"},
        {"id": "f3", "check_id": "c.low", "severity": "low", "title": "Debug on", "message": "Debug flag.", "evidence": {"file": "app/main.py", "start_line": 1}, "source_tool": "vibesecure"},
    ]
    (out / "report.json").write_text(json.dumps({"verdict": {"status": "issues_found", "counts": {"high": 1}}, "findings": findings}), encoding="utf-8")
    con = sqlite3.connect(out / "graph.db")
    con.executescript(
        "CREATE TABLE nodes (id TEXT PRIMARY KEY, type TEXT, name TEXT, data TEXT);"
        "CREATE TABLE edges (source TEXT, target TEXT, type TEXT, data TEXT);"
        "INSERT INTO nodes VALUES ('n1','route','GET /orders/{id}','{}'), ('n2','datastore','orders_table','{}');"
        "INSERT INTO edges VALUES ('n1','n2','reads','{}');"
    )
    con.commit()
    con.close()
    return out


def test_a_question_is_stored_waits_and_is_answered(tmp_path: Path) -> None:
    out, db = make_scan(tmp_path), tmp_path / "cache"
    chat = chats.ask(out, "  Which route is worst?  ", "agent", cache_dir=db)
    assert chat["messages"][0]["text"] == "Which route is worst?" and chats.list_chats(out, db)[0]["waiting"]
    with pytest.raises(chats.ChatError):
        chats.ask(out, "again", "agent", cid=chat["id"], cache_dir=db)  # one open question at a time
    item = chats.next_open(out, db)
    assert item is not None and item["conversation_id"] == chat["id"] and item["question"] == "Which route is worst?"
    chats.reply(out, chat["id"], "The orders route.", "agent", db)
    assert chats.next_open(out, db) is None and not chats.list_chats(out, db)[0]["waiting"]
    chats.ask(out, "why?", "agent", cid=chat["id"], cache_dir=db)
    assert chats.next_open(out, db)["history"][-1]["text"] == "The orders route."  # type: ignore[index]


def test_launch_route_questions_are_not_offered_to_the_agent_and_cancel_withdraws(tmp_path: Path) -> None:
    out, db = make_scan(tmp_path), tmp_path / "cache"
    key_chat = chats.ask(out, "q1", "launch", cache_dir=db)
    assert chats.next_open(out, db) is None
    agent_chat = chats.ask(out, "q2", "agent", cache_dir=db)
    chats.cancel(out, agent_chat["id"], db)
    assert chats.next_open(out, db) is None and not chats.get(out, key_chat["id"], db)["messages"][-1].get("cancelled")


def test_the_chat_store_refuses_bad_ids_and_bad_text(tmp_path: Path) -> None:
    out, db = make_scan(tmp_path), tmp_path / "cache"
    for bad in ("../x", "..", "zz", "", "0" * 12):
        with pytest.raises(chats.ChatError):
            chats.get(out, bad, db)
    with pytest.raises(chats.ChatError):
        chats.ask(out, "   ", "agent", cache_dir=db)
    with pytest.raises(chats.ChatError):
        chats.ask(out, "x" * (chats.MAX_QUESTION + 1), "agent", cache_dir=db)
    with pytest.raises(chats.ChatError):
        chats.ask(out, "ok", "carrier-pigeon", cache_dir=db)
    with pytest.raises(chats.ChatError):
        chats.ask(out, "ok", "key", cache_dir=db)  # the API-key route is gone
    with pytest.raises(chats.ChatError):
        chats.reply(out, chats.ask(out, "q", "agent", cache_dir=db)["id"], "", "agent", db)


def test_a_conversation_belongs_to_its_scan_and_survives_a_route_switch(tmp_path: Path) -> None:
    out, db = make_scan(tmp_path), tmp_path / "cache"
    other = tmp_path / "other"
    other.mkdir()
    chat = chats.ask(out, "q1", "agent", cache_dir=db)
    with pytest.raises(chats.ChatError):
        chats.get(other, chat["id"], db)  # another scan cannot read or answer it
    chats.reply(out, chat["id"], "a1", "agent", db)
    chats.ask(out, "q2", "launch", cid=chat["id"], cache_dir=db)  # switched to the launch route mid-conversation
    chats.reply(out, chat["id"], "a2", "claude-code", db)
    got = chats.get(out, chat["id"], db)
    assert [(m["role"], m["text"], m.get("by")) for m in got["messages"]] == [("user", "q1", None), ("assistant", "a1", "agent"), ("user", "q2", None), ("assistant", "a2", "claude-code")]


def test_every_call_is_traced_with_its_ids_time_and_outcome(tmp_path: Path) -> None:
    out, db = make_scan(tmp_path), tmp_path / "cache"
    chat = chats.ask(out, "q1", "agent", cache_dir=db)
    assert [c["outcome"] for c in chats.calls(out, chat["id"], db)] == ["waiting"]
    chats.reply(out, chat["id"], "a1", "agent", db)
    call = chats.calls(out, chat["id"], db)[0]
    assert (call["route"], call["kind"], call["outcome"], call["prompt"], call["response"]) == ("agent", "answer", "answered", "q1", "a1")
    assert call["seconds"] is not None and call["cost_usd"] is None and call["message_id"] == chat["messages"][0]["id"]  # an agent reports no cost
    chats.ask(out, "q2", "agent", cid=chat["id"], cache_dir=db)
    chats.cancel(out, chat["id"], db)
    assert chats.calls(out, chat["id"], db)[-1]["outcome"] == "cancelled"
    chats.record_call(out, chat["id"], "answer", "launch", chats.now(), "answered", db, model="m", prompt="p", response="r", input_tokens=10, output_tokens=2, cost_usd=0.01, seconds=1.5)
    last = chats.calls(out, chat["id"], db)[-1]
    assert (last["model"], last["input_tokens"], last["cost_usd"], len(last["id"])) == ("m", 10, 0.01, 12)


def test_clear_history_deletes_everything(tmp_path: Path) -> None:
    out, db = make_scan(tmp_path), tmp_path / "cache"
    chats.ask(out, "q", "agent", cache_dir=db)
    chats.clear_history(db)
    assert chats.list_chats(out, db) == []


def test_lookups_are_read_only_capped_and_never_pass_on_a_secret_scanners_text(tmp_path: Path) -> None:
    out = make_scan(tmp_path)
    found = chat_context.findings(out)
    assert [f["id"] for f in found] == ["f2", "f1", "f3"]  # most severe first
    assert "SECRETVALUE" not in json.dumps(found) and found[0]["file"] == "config.py"
    assert [f["id"] for f in chat_context.findings(out, query="orders")] == ["f1"]
    hit = chat_context.node(out, "orders")
    assert {n["id"] for n in hit["nodes"]} == {"n1", "n2"} and hit["edges"][0]["type"] == "reads"
    assert chat_context.node(out, "x'; DROP TABLE nodes; --") == {"nodes": [], "edges": []}  # a value, never SQL
    assert chat_context.node(out, "%")["nodes"] == []  # wildcards are escaped
    con = sqlite3.connect(out / "graph.db")
    assert con.execute("SELECT count(*) FROM nodes").fetchone()[0] == 2
    con.close()


def test_the_trim_drops_extra_scan_facts_first_then_the_oldest_pairs_and_never_the_question(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    out = make_scan(tmp_path)
    history = [{"id": i, "role": "user" if i % 2 == 0 else "assistant", "text": f"message {i} " + "word " * 400} for i in range(8)]
    full = chat_model.build_user(out, "orders?", history[:2])
    assert "orders_table" in full and "message 0" in full  # plenty of room: nothing trimmed
    monkeypatch.setenv("VIBESECURE_CHAT_CONTEXT_TOKENS", "8000")  # room for about 4,000 tokens
    trimmed = chat_model.build_user(out, "orders?", history)
    assert "orders_table" not in trimmed  # the graph facts went first
    assert "message 0" not in trimmed and "message 7" in trimmed  # then the oldest pairs, newest kept
    assert trimmed.rstrip().endswith("Question: orders?")
    assert estimate_tokens(chat_model.CHAT_PREFIX + trimmed) <= int(8000 * 0.7)


def test_waiting_returns_a_question_at_once_times_out_when_none_comes_and_catches_a_late_one(tmp_path: Path) -> None:
    import threading
    import time

    out, db = make_scan(tmp_path), tmp_path / "cache"
    started = time.monotonic()
    assert chats.wait_open(out, 0.6, db) is None and time.monotonic() - started >= 0.5  # nothing asked: gives up after the wait
    chat = chats.ask(out, "ready?", "agent", cache_dir=db)
    started = time.monotonic()
    item = chats.wait_open(out, 5, db)
    assert item is not None and item["conversation_id"] == chat["id"] and time.monotonic() - started < 1  # already open: no waiting
    chats.reply(out, chat["id"], "yes", "agent", db)
    threading.Timer(0.7, lambda: chats.ask(out, "late question", "agent", cid=chat["id"], cache_dir=db)).start()
    started = time.monotonic()
    late = chats.wait_open(out, 5, db)
    assert late is not None and late["question"] == "late question" and time.monotonic() - started < 3  # caught within about a poll of arriving
