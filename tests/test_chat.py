import json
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
    graph = {"nodes": [{"id": "api", "kind": "module", "label": "Orders API", "summary": "GET /orders/{id}"}, {"id": "db", "kind": "datastore", "label": "orders_table"}],
             "files": [], "links": [{"a": "n:api", "b": "n:db", "k": "reads", "w": 1}]}  # fmt: skip
    (out / "graph.json").write_text(json.dumps(graph), encoding="utf-8")
    return out


def test_a_question_is_stored_waits_and_is_answered(tmp_path: Path) -> None:
    out, db = make_scan(tmp_path), tmp_path / "cache"
    chat = chats.ask(out, "  Which route is worst?  ", "launch", cache_dir=db)
    assert chat["route"] == "launch" and chat["messages"][0]["text"] == "Which route is worst?" and chats.list_chats(out, db)[0]["waiting"]
    with pytest.raises(chats.ChatError):
        chats.ask(out, "again", "launch", cid=chat["id"], cache_dir=db)  # one open question at a time
    chats.reply(out, chat["id"], "The orders route.", "claude-code", db)
    assert not chats.list_chats(out, db)[0]["waiting"]
    got = chats.ask(out, "why?", "launch", cid=chat["id"], cache_dir=db)
    assert [m["text"] for m in got["messages"]] == ["Which route is worst?", "The orders route.", "why?"]


def test_only_claude_code_answers_and_cancel_withdraws(tmp_path: Path) -> None:
    out, db = make_scan(tmp_path), tmp_path / "cache"
    with pytest.raises(chats.ChatError):
        chats.ask(out, "q", "agent", cache_dir=db)  # the waiting-agent route is gone (2026-11-26)
    chat = chats.ask(out, "q", "launch", cache_dir=db)
    chats.cancel(out, chat["id"], db)
    assert chats.get(out, chat["id"], db)["messages"][-1].get("cancelled") and not chats.list_chats(out, db)[0]["waiting"]


def test_the_chat_store_refuses_bad_ids_and_bad_text(tmp_path: Path) -> None:
    out, db = make_scan(tmp_path), tmp_path / "cache"
    for bad in ("../x", "..", "zz", "", "0" * 12):
        with pytest.raises(chats.ChatError):
            chats.get(out, bad, db)
    with pytest.raises(chats.ChatError):
        chats.ask(out, "   ", "launch", cache_dir=db)
    with pytest.raises(chats.ChatError):
        chats.ask(out, "x" * (chats.MAX_QUESTION + 1), "launch", cache_dir=db)
    with pytest.raises(chats.ChatError):
        chats.ask(out, "ok", "carrier-pigeon", cache_dir=db)
    with pytest.raises(chats.ChatError):
        chats.ask(out, "ok", "key", cache_dir=db)  # the API-key route is gone
    with pytest.raises(chats.ChatError):
        chats.reply(out, chats.ask(out, "q", "launch", cache_dir=db)["id"], "", "claude-code", db)


def test_a_conversation_belongs_to_its_scan(tmp_path: Path) -> None:
    out, db = make_scan(tmp_path), tmp_path / "cache"
    other = tmp_path / "other"
    other.mkdir()
    chat = chats.ask(out, "q1", "launch", cache_dir=db)
    with pytest.raises(chats.ChatError):
        chats.get(other, chat["id"], db)  # another scan cannot read or answer it
    chats.reply(out, chat["id"], "a1", "claude-code", db)
    got = chats.get(out, chat["id"], db)
    assert [(m["role"], m["text"], m.get("by")) for m in got["messages"]] == [("user", "q1", None), ("assistant", "a1", "claude-code")]


def test_every_call_is_traced_with_its_ids_time_and_outcome(tmp_path: Path) -> None:
    out, db = make_scan(tmp_path), tmp_path / "cache"
    chat = chats.ask(out, "q1", "launch", cache_dir=db)
    assert chats.calls(out, chat["id"], db) == []  # the app traces the call it makes, with what it cost
    chats.record_call(out, chat["id"], "answer", "launch", chats.now(), "answered", db, model="m", prompt="p", response="r", input_tokens=10, output_tokens=2, cost_usd=0.01, seconds=1.5)
    last = chats.calls(out, chat["id"], db)[-1]
    assert (last["route"], last["model"], last["input_tokens"], last["cost_usd"], len(last["id"])) == ("launch", "m", 10, 0.01, 12)


def test_clear_history_deletes_everything(tmp_path: Path) -> None:
    out, db = make_scan(tmp_path), tmp_path / "cache"
    chats.ask(out, "q", "launch", cache_dir=db)
    chats.clear_history(db)
    assert chats.list_chats(out, db) == []


def test_lookups_are_read_only_capped_and_never_pass_on_a_secret_scanners_text(tmp_path: Path) -> None:
    out = make_scan(tmp_path)
    found = chat_context.findings(out)
    assert [f["id"] for f in found] == ["f2", "f1", "f3"]  # most severe first
    assert "SECRETVALUE" not in json.dumps(found) and found[0]["file"] == "config.py"
    assert [f["id"] for f in chat_context.findings(out, query="orders")] == ["f1"]
    hit = chat_context.node(out, "orders")
    assert {n["id"] for n in hit["nodes"]} == {"n:api", "n:db"} and hit["edges"][0]["type"] == "reads"
    assert chat_context.node(out, "x'; DROP TABLE nodes; --") == {"nodes": [], "edges": []}  # plain text matching, nothing runs
    assert chat_context.node(out, "%")["nodes"] == []  # no wildcards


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
