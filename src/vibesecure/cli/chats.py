"""Conversations with VibeSecure, and a trace of every model call made for them, in one SQLite file: `chat.db` in the cache dir.

The app and the user's coding agent (through the MCP server or `vibesecure review chat`) are separate processes, so this
file is where they meet: the app writes a question, the agent reads it and writes the reply, the app shows it. SQLite in
WAL mode makes that safe. A conversation belongs to one scan folder, named by its run id (cli/runs.py).

Nothing is deleted when a conversation is summarised: summaries only change what is sent to a model. Every call is
traced: ids, kind, route, model, the full prompt and response, tokens, cost, start time, duration and outcome. Agent-route
calls record the prompt handed over and the time to answer; tokens and cost are not reported by an agent and stay empty.
Stored prompts contain repo-derived text, which is why this file lives in the cache dir and `clear_history` deletes it.
Text is stored and shown as text, never run or interpreted.
"""

import re
import secrets
import sqlite3
import time
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from vibesecure.cache.content_hash_cache import default_cache_dir
from vibesecure.cli.runs import run_id

DB_FILE = "chat.db"
MAX_QUESTION = 4_000
MAX_REPLY = 20_000
MAX_CHATS = 200  # per scan
ID_RE = re.compile(r"^[0-9a-f]{12}$")
ROUTES = ("agent", "launch")  # launch: the app starts the person's own coding agent itself
HISTORY_FOR_AGENT = 6  # messages handed to the agent with a question

_SCHEMA = """
CREATE TABLE IF NOT EXISTS chats (
    id TEXT PRIMARY KEY, run_id TEXT NOT NULL, title TEXT NOT NULL, tab TEXT NOT NULL, route TEXT NOT NULL,
    created TEXT NOT NULL, updated TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS chats_run ON chats(run_id, updated);
CREATE TABLE IF NOT EXISTS messages (
    id INTEGER PRIMARY KEY AUTOINCREMENT, chat_id TEXT NOT NULL, role TEXT NOT NULL, text TEXT NOT NULL, at TEXT NOT NULL,
    author TEXT, cancelled INTEGER NOT NULL DEFAULT 0);
CREATE INDEX IF NOT EXISTS messages_chat ON messages(chat_id, id);
CREATE TABLE IF NOT EXISTS calls (
    id TEXT PRIMARY KEY, chat_id TEXT NOT NULL, message_id INTEGER, kind TEXT NOT NULL, route TEXT NOT NULL, model TEXT,
    prompt TEXT, response TEXT, input_tokens INTEGER, output_tokens INTEGER, cost_usd REAL, started TEXT NOT NULL,
    seconds REAL, outcome TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS calls_chat ON calls(chat_id, started);
CREATE TABLE IF NOT EXISTS memory (
    id INTEGER PRIMARY KEY AUTOINCREMENT, text TEXT NOT NULL, created TEXT NOT NULL, source_chat_id TEXT, source_message_id INTEGER);
CREATE TABLE IF NOT EXISTS memory_proposals (
    id INTEGER PRIMARY KEY AUTOINCREMENT, text TEXT NOT NULL, chat_id TEXT, message_id INTEGER, call_id TEXT, proposed_by TEXT NOT NULL,
    state TEXT NOT NULL DEFAULT 'pending', at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS summaries (
    id INTEGER PRIMARY KEY AUTOINCREMENT, chat_id TEXT NOT NULL, upto_message_id INTEGER NOT NULL, text TEXT NOT NULL,
    call_id TEXT, at TEXT NOT NULL);
"""


class ChatError(ValueError):
    """A request the chat store will not honour: bad id, empty or too long text, an unknown conversation."""


def _now() -> str:
    return datetime.now(UTC).isoformat(timespec="milliseconds")


def _seconds_since(started: str) -> float:
    try:
        return max(0.0, (datetime.now(UTC) - datetime.fromisoformat(started)).total_seconds())
    except ValueError:
        return 0.0


def _db_path(cache_dir: Path | None) -> Path:
    return (cache_dir or default_cache_dir()) / DB_FILE


@contextmanager
def connection(cache_dir: Path | None) -> Iterator[sqlite3.Connection]:
    path = _db_path(cache_dir)
    path.parent.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(path, timeout=10)
    con.row_factory = sqlite3.Row
    try:
        con.execute("PRAGMA journal_mode=WAL")
        con.executescript(_SCHEMA)
        with con:  # one transaction per call: commit on success, roll back on error
            yield con
    finally:
        con.close()


def _message(row: sqlite3.Row) -> dict[str, Any]:
    m: dict[str, Any] = {"id": row["id"], "role": row["role"], "text": row["text"], "at": row["at"]}
    if row["author"]:
        m["by"] = row["author"]
    if row["cancelled"]:
        m["cancelled"] = True
    return m


def _chat(con: sqlite3.Connection, run: str, cid: str) -> dict[str, Any]:
    if not ID_RE.match(cid):
        raise ChatError("unknown conversation")
    row = con.execute("SELECT * FROM chats WHERE id = ? AND run_id = ?", (cid, run)).fetchone()
    if row is None:
        raise ChatError("unknown conversation")
    chat = {k: row[k] for k in ("id", "title", "tab", "route", "created", "updated")}
    chat["messages"] = [_message(m) for m in con.execute("SELECT * FROM messages WHERE chat_id = ? ORDER BY id", (cid,))]
    return chat


def _waiting(chat: dict[str, Any]) -> bool:
    """True while the last message is a question nobody has answered."""
    msgs = chat["messages"]
    return bool(msgs) and msgs[-1]["role"] == "user" and not msgs[-1].get("cancelled")


def next_waiting(chat: dict[str, Any]) -> dict[str, Any] | None:
    """The open question in a conversation (its last message), or None."""
    return chat["messages"][-1] if _waiting(chat) else None


def get(out_dir: Path, cid: str, cache_dir: Path | None = None) -> dict[str, Any]:
    with connection(cache_dir) as con:
        return _chat(con, run_id(out_dir), cid)


def list_chats(out_dir: Path, cache_dir: Path | None = None) -> list[dict[str, Any]]:
    """Newest first, without the messages: id, title, tab, route, when, and whether a question is still waiting."""
    with connection(cache_dir) as con:
        ids = [r["id"] for r in con.execute("SELECT id FROM chats WHERE run_id = ? ORDER BY updated DESC LIMIT ?", (run_id(out_dir), MAX_CHATS))]
        found = []
        for cid in ids:
            chat = _chat(con, run_id(out_dir), cid)
            found.append({k: chat[k] for k in ("id", "title", "tab", "route", "created", "updated")} | {"waiting": _waiting(chat)})
        return found


def _check_text(text: object, limit: int) -> str:
    if not isinstance(text, str) or not text.strip():
        raise ChatError("the message is empty")
    if len(text) > limit:
        raise ChatError(f"the message is longer than {limit} characters")
    return text.strip()


def _trace(con: sqlite3.Connection, chat_id: str, kind: str, route: str, started: str, outcome: str, message_id: int | None = None,
           model: str | None = None, prompt: str | None = None, response: str | None = None, input_tokens: int | None = None,
           output_tokens: int | None = None, cost_usd: float | None = None, seconds: float | None = None) -> str:  # fmt: skip
    call_id = secrets.token_hex(6)
    con.execute(
        "INSERT INTO calls (id, chat_id, message_id, kind, route, model, prompt, response, input_tokens, output_tokens, cost_usd, started, seconds, outcome)"
        " VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        (call_id, chat_id, message_id, kind, route, model, prompt, response, input_tokens, output_tokens, cost_usd, started, seconds, outcome),
    )
    return call_id


def record_call(out_dir: Path, cid: str, kind: str, route: str, started: str, outcome: str, cache_dir: Path | None = None, **fields: Any) -> str:
    """Trace one model call (key route: an answer, a summary, a memory proposal). Returns the call id."""
    with connection(cache_dir) as con:
        _chat(con, run_id(out_dir), cid)  # refuses an unknown conversation
        return _trace(con, cid, kind, route, started, outcome, **fields)


def calls(out_dir: Path, cid: str, cache_dir: Path | None = None) -> list[dict[str, Any]]:
    """The trace of a conversation, oldest first."""
    with connection(cache_dir) as con:
        _chat(con, run_id(out_dir), cid)
        return [dict(r) for r in con.execute("SELECT * FROM calls WHERE chat_id = ? ORDER BY started", (cid,))]


def now() -> str:
    """The timestamp format of the trace, for callers that time a call themselves."""
    return _now()


def ask(out_dir: Path, text: object, route: str, tab: str = "scan", cid: str | None = None, cache_dir: Path | None = None) -> dict[str, Any]:
    """Add a question to a conversation (a new one when cid is None) and return the whole conversation."""
    question = _check_text(text, MAX_QUESTION)
    if route not in ROUTES:
        raise ChatError("unknown route")
    run, stamp = run_id(out_dir), _now()
    with connection(cache_dir) as con:
        if cid is None:
            if con.execute("SELECT count(*) FROM chats WHERE run_id = ?", (run,)).fetchone()[0] >= MAX_CHATS:
                raise ChatError("too many conversations; use clear history in Settings")
            cid = secrets.token_hex(6)
            con.execute("INSERT INTO chats (id, run_id, title, tab, route, created, updated) VALUES (?,?,?,?,?,?,?)", (cid, run, question[:60], tab, route, stamp, stamp))
        else:
            if _waiting(_chat(con, run, cid)):
                raise ChatError("the last question has not been answered yet")
            con.execute("UPDATE chats SET route = ?, updated = ? WHERE id = ?", (route, stamp, cid))
        mid = con.execute("INSERT INTO messages (chat_id, role, text, at) VALUES (?,?,?,?)", (cid, "user", question, stamp)).lastrowid
        if route == "agent":  # the call is open until the agent answers or the question is withdrawn
            _trace(con, cid, "answer", "agent", stamp, "waiting", message_id=mid, prompt=question)
        return _chat(con, run, cid)


def reply(out_dir: Path, cid: str, text: object, by: str, cache_dir: Path | None = None) -> dict[str, Any]:
    """Add the answer to the open question. `by` is who wrote it: "agent" (the agent the person prompts) or the agent the app started ("claude-code")."""
    answer, run, stamp = _check_text(text, MAX_REPLY), run_id(out_dir), _now()
    with connection(cache_dir) as con:
        question = next_waiting(_chat(con, run, cid))
        if question is None:
            raise ChatError("there is no open question in this conversation")
        con.execute("INSERT INTO messages (chat_id, role, text, at, author) VALUES (?,?,?,?,?)", (cid, "assistant", answer, stamp, by))
        con.execute("UPDATE chats SET updated = ? WHERE id = ?", (stamp, cid))
        if by == "agent":
            started = con.execute("SELECT started FROM calls WHERE message_id = ? AND route = 'agent' AND outcome = 'waiting'", (question["id"],)).fetchone()
            con.execute(
                "UPDATE calls SET response = ?, seconds = ?, outcome = 'answered' WHERE message_id = ? AND route = 'agent' AND outcome = 'waiting'",
                (answer, _seconds_since(started["started"]) if started else None, question["id"]),
            )
        return _chat(con, run, cid)


def cancel(out_dir: Path, cid: str, cache_dir: Path | None = None) -> dict[str, Any]:
    """Withdraw the open question (the user changed route, or gave up waiting)."""
    run = run_id(out_dir)
    with connection(cache_dir) as con:
        question = next_waiting(_chat(con, run, cid))
        if question is not None:
            con.execute("UPDATE messages SET cancelled = 1 WHERE id = ?", (question["id"],))
            con.execute("UPDATE calls SET outcome = 'cancelled' WHERE message_id = ? AND outcome = 'waiting'", (question["id"],))
            con.execute("UPDATE chats SET updated = ? WHERE id = ?", (_now(), cid))
        return _chat(con, run, cid)


def next_open(out_dir: Path, cache_dir: Path | None = None) -> dict[str, Any] | None:
    """The oldest question waiting on the coding agent, with its last few messages; None when nothing waits."""
    run = run_id(out_dir)
    with connection(cache_dir) as con:
        for r in con.execute("SELECT id FROM chats WHERE run_id = ? AND route = 'agent' ORDER BY updated", (run,)).fetchall():
            chat = _chat(con, run, r["id"])
            if _waiting(chat):
                return {"conversation_id": chat["id"], "question": chat["messages"][-1]["text"], "history": chat["messages"][-1 - HISTORY_FOR_AGENT : -1]}
    return None


def latest_summary(out_dir: Path, cid: str, cache_dir: Path | None = None) -> dict[str, Any] | None:
    """The newest summary of a conversation: its text and the id of the last message it covers."""
    with connection(cache_dir) as con:
        _chat(con, run_id(out_dir), cid)
        row = con.execute("SELECT text, upto_message_id FROM summaries WHERE chat_id = ? ORDER BY id DESC LIMIT 1", (cid,)).fetchone()
        return {"text": row["text"], "upto_message_id": row["upto_message_id"]} if row else None


def add_summary(out_dir: Path, cid: str, upto_message_id: int, text: str, call_id: str | None = None, cache_dir: Path | None = None) -> None:
    """Keep a summary of the messages up to and including `upto_message_id`. Earlier summaries stay, as part of the record."""
    with connection(cache_dir) as con:
        _chat(con, run_id(out_dir), cid)
        con.execute("INSERT INTO summaries (chat_id, upto_message_id, text, call_id, at) VALUES (?,?,?,?,?)", (cid, upto_message_id, text, call_id, _now()))


def wait_open(out_dir: Path, seconds: float, cache_dir: Path | None = None) -> dict[str, Any] | None:
    """Block until a question is waiting for the coding agent, or `seconds` pass. Checked twice a second, so an agent that
    keeps calling this answers a new question within about half a second of it being asked."""
    deadline = time.monotonic() + max(0.0, seconds)
    while True:
        item = next_open(out_dir, cache_dir)
        if item is not None or time.monotonic() >= deadline:
            return item
        time.sleep(0.5)


def clear_history(cache_dir: Path | None = None) -> None:
    """Delete every conversation, trace and summary: the whole file, with its write-ahead companions."""
    base = _db_path(cache_dir)
    for suffix in ("", "-wal", "-shm"):
        base.with_name(base.name + suffix).unlink(missing_ok=True)
