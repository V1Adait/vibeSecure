"""Conversations with VibeSecure, saved as one small JSON file each in `chats/` inside the scan's output folder.

The app and the user's coding agent (through the MCP server or `vibesecure review chat`) are separate processes, so
this folder is where they meet: the app writes a question, the agent reads it and writes the reply, the app shows it.
Writes are atomic (temp file, then rename). Nothing here is ever run or interpreted; text is stored and shown as text.
"""

import json
import os
import re
import secrets
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

CHATS_DIR = "chats"
MAX_QUESTION = 4_000
MAX_REPLY = 20_000
MAX_CHATS = 200
ID_RE = re.compile(r"^[0-9a-f]{12}$")
ROUTES = ("agent", "key")


class ChatError(ValueError):
    """A request the chat store will not honour: bad id, empty or too long text, an unknown conversation."""


def _dir(out_dir: Path) -> Path:
    return out_dir / CHATS_DIR


def _path(out_dir: Path, cid: str) -> Path:
    if not ID_RE.match(cid):
        raise ChatError("unknown conversation")
    return _dir(out_dir) / f"{cid}.json"


def _now() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds")


def _write(out_dir: Path, chat: dict[str, Any]) -> None:
    folder = _dir(out_dir)
    folder.mkdir(parents=True, exist_ok=True)
    target = _path(out_dir, chat["id"])
    tmp = target.with_suffix(".tmp")
    tmp.write_text(json.dumps(chat, indent=1), encoding="utf-8")
    os.replace(tmp, target)


def get(out_dir: Path, cid: str) -> dict[str, Any]:
    try:
        data = json.loads(_path(out_dir, cid).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        raise ChatError("unknown conversation") from None
    if not isinstance(data, dict) or not isinstance(data.get("messages"), list):
        raise ChatError("unknown conversation")
    return data


def list_chats(out_dir: Path) -> list[dict[str, Any]]:
    """Newest first, without the messages: id, title, tab, route, when, and whether a question is still waiting."""
    found: list[dict[str, Any]] = []
    for path in _dir(out_dir).glob("*.json") if _dir(out_dir).is_dir() else []:
        try:
            chat = get(out_dir, path.stem)
        except ChatError:
            continue
        found.append({k: chat.get(k) for k in ("id", "title", "tab", "route", "created", "updated")} | {"waiting": _waiting(chat)})
    found.sort(key=lambda c: str(c.get("updated") or ""), reverse=True)
    return found[:MAX_CHATS]


def _waiting(chat: dict[str, Any]) -> bool:
    """True while the last message is a question nobody has answered."""
    msgs = chat["messages"]
    return bool(msgs) and msgs[-1].get("role") == "user" and not msgs[-1].get("cancelled")


def next_waiting(chat: dict[str, Any]) -> dict[str, Any] | None:
    """The open question in a conversation (its last message), or None."""
    return chat["messages"][-1] if _waiting(chat) else None


def _check_text(text: object, limit: int) -> str:
    if not isinstance(text, str) or not text.strip():
        raise ChatError("the message is empty")
    if len(text) > limit:
        raise ChatError(f"the message is longer than {limit} characters")
    return text.strip()


def ask(out_dir: Path, text: object, route: str, tab: str = "scan", cid: str | None = None) -> dict[str, Any]:
    """Add a question to a conversation (a new one when cid is None) and return the whole conversation."""
    question = _check_text(text, MAX_QUESTION)
    if route not in ROUTES:
        raise ChatError("unknown route")
    if cid is None:
        if len(list_chats(out_dir)) >= MAX_CHATS:
            raise ChatError("too many conversations; delete some chat files in the scan folder")
        chat: dict[str, Any] = {"id": secrets.token_hex(6), "title": question[:60], "tab": tab, "created": _now(), "messages": []}
    else:
        chat = get(out_dir, cid)
        if _waiting(chat):
            raise ChatError("the last question has not been answered yet")
    chat["route"] = route
    chat["updated"] = _now()
    chat["messages"].append({"role": "user", "text": question, "at": chat["updated"]})
    _write(out_dir, chat)
    return chat


def reply(out_dir: Path, cid: str, text: object, by: str) -> dict[str, Any]:
    """Add the answer to the open question. `by` is who wrote it: "agent" or "model"."""
    answer = _check_text(text, MAX_REPLY)
    chat = get(out_dir, cid)
    if not _waiting(chat):
        raise ChatError("there is no open question in this conversation")
    chat["updated"] = _now()
    chat["messages"].append({"role": "assistant", "text": answer, "at": chat["updated"], "by": by})
    _write(out_dir, chat)
    return chat


def cancel(out_dir: Path, cid: str) -> dict[str, Any]:
    """Withdraw the open question (the user changed route, or gave up waiting)."""
    chat = get(out_dir, cid)
    if _waiting(chat):
        chat["messages"][-1]["cancelled"] = True
        chat["updated"] = _now()
        _write(out_dir, chat)
    return chat


def next_open(out_dir: Path) -> dict[str, Any] | None:
    """The oldest conversation waiting on the coding agent, with its last few messages; None when nothing waits."""
    waiting = [c for c in list_chats(out_dir) if c["waiting"] and c["route"] == "agent"]
    if not waiting:
        return None
    waiting.sort(key=lambda c: str(c.get("updated") or ""))
    chat = get(out_dir, str(waiting[0]["id"]))
    return {"conversation_id": chat["id"], "question": chat["messages"][-1]["text"], "history": chat["messages"][-7:-1]}
