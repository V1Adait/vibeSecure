"""Long-term memory: short notes about the person and their projects, shared by every conversation, kept in `chat.db`.

Nothing becomes a note unless the person approved it (decided 2026-10-30). A model or the coding agent may only *propose*;
a proposal waits, shown as plain text with where it came from, until the person approves, edits or rejects it. Proposals
are made from the person's own message only, never from scan data or earlier answers, because those can carry planted text.
Approved notes are sent to a model fenced as data, and are capped in number and length.
"""

from pathlib import Path
from typing import Any

from vibesecure.cli import chats
from vibesecure.cli.chats import ChatError

MAX_ITEMS = 20
MAX_TEXT = 300
MAX_PENDING = 10


def _clean(text: object) -> str:
    if not isinstance(text, str) or not text.strip():
        raise ChatError("the note is empty")
    return " ".join(text.split())[:MAX_TEXT]


def items(cache_dir: Path | None = None) -> list[dict[str, Any]]:
    with chats.connection(cache_dir) as con:
        return [dict(r) for r in con.execute("SELECT id, text, created, source_chat_id FROM memory ORDER BY id")]


def pending(cache_dir: Path | None = None) -> list[dict[str, Any]]:
    with chats.connection(cache_dir) as con:
        return [dict(r) for r in con.execute("SELECT id, text, chat_id, message_id, proposed_by, at FROM memory_proposals WHERE state = 'pending' ORDER BY id")]


def add(text: object, cache_dir: Path | None = None) -> dict[str, Any]:
    """A note the person typed themselves: no proposal step, because they wrote it."""
    note = _clean(text)
    with chats.connection(cache_dir) as con:
        if con.execute("SELECT count(*) FROM memory").fetchone()[0] >= MAX_ITEMS:
            raise ChatError(f"memory holds at most {MAX_ITEMS} notes; delete one first")
        con.execute("INSERT INTO memory (text, created) VALUES (?, ?)", (note, chats.now()))
        return {"text": note}


def propose(text: object, proposed_by: str, chat_id: str | None = None, message_id: int | None = None, call_id: str | None = None, cache_dir: Path | None = None) -> bool:
    """Queue a suggestion for the person to approve. False when it is a duplicate or the queue is full."""
    note = _clean(text)
    with chats.connection(cache_dir) as con:
        known = {r[0].lower() for r in con.execute("SELECT text FROM memory UNION ALL SELECT text FROM memory_proposals WHERE state = 'pending'")}
        queued = con.execute("SELECT count(*) FROM memory_proposals WHERE state = 'pending'").fetchone()[0]
        if note.lower() in known or queued >= MAX_PENDING:
            return False
        con.execute(
            "INSERT INTO memory_proposals (text, chat_id, message_id, call_id, proposed_by, at) VALUES (?,?,?,?,?,?)",
            (note, chat_id, message_id, call_id, proposed_by, chats.now()),
        )
        return True


def decide(proposal_id: int, approve: bool, edited: object = None, cache_dir: Path | None = None) -> None:
    """Approve (optionally with the person's own wording) or reject one pending proposal."""
    with chats.connection(cache_dir) as con:
        row = con.execute("SELECT * FROM memory_proposals WHERE id = ? AND state = 'pending'", (proposal_id,)).fetchone()
        if row is None:
            raise ChatError("that suggestion is no longer waiting")
        if approve:
            if con.execute("SELECT count(*) FROM memory").fetchone()[0] >= MAX_ITEMS:
                raise ChatError(f"memory holds at most {MAX_ITEMS} notes; delete one first")
            note = _clean(edited if edited is not None else row["text"])
            con.execute("INSERT INTO memory (text, created, source_chat_id, source_message_id) VALUES (?,?,?,?)", (note, chats.now(), row["chat_id"], row["message_id"]))
        con.execute("UPDATE memory_proposals SET state = ? WHERE id = ?", ("approved" if approve else "rejected", proposal_id))


def delete(item_id: int, cache_dir: Path | None = None) -> None:
    with chats.connection(cache_dir) as con:
        con.execute("DELETE FROM memory WHERE id = ?", (item_id,))


def notes_text(cache_dir: Path | None = None) -> str:
    """The approved notes, one per line, as sent to a model or the coding agent (the caller fences them)."""
    return "\n".join(f"- {i['text']}" for i in items(cache_dir))
