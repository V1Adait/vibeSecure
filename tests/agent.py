"""A scripted stand-in for the user's coding agent, for tests.

The scan lists what it cannot judge as pending items; the agent answers them between scans. `scan_with_agent` does
that loop the way a user's agent would: map, answer every new item with `decide(item)`, map again, until nothing new
is asked. The answers go through the real `AnswerStore` (schema-checked) and the scan applies them with its real checks
(quotes found in the code, data arguments seen at call sites), so a test sees exactly what a user would get.
"""

import re
from collections.abc import Callable
from pathlib import Path
from typing import Any

from vibesecure.graph.sqlite_store import SqliteGraphStore
from vibesecure.l0.coverage import list_files
from vibesecure.l1.answers import AnswerStore
from vibesecure.l1.pending import PendingItem
from vibesecure.l1.pipeline import L1Result, run_l1

Decide = Callable[[PendingItem], dict[str, Any] | None]
FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "agent-callgraph"
MAX_ROUNDS = 5


def scan_with_agent(root: Path, work: Path, decide: Decide, answers: AnswerStore | None = None, **kwargs: Any) -> tuple[L1Result, SqliteGraphStore, AnswerStore, list[PendingItem]]:
    """(the last scan, its graph, the answers given, every item the agent was asked, in order)."""
    answers = answers if answers is not None else AnswerStore()
    asked: list[PendingItem] = []
    kwargs.setdefault("fetch", None)
    for _ in range(MAX_ROUNDS):
        graph = SqliteGraphStore()
        l1 = run_l1(root, list_files(root), graph, None, work_dir=work, answers=answers, **kwargs)
        new = [i for i in l1.pending if answers.get(i.id, i.kind) is None and i.id not in {a.id for a in asked}]
        if not new:
            return l1, graph, answers, asked
        for item in new:
            asked.append(item)
            reply = decide(item)
            if reply is not None:
                answers.submit(item.id, item.kind, reply)
    return l1, graph, answers, asked


def site_line(root: Path, item: PendingItem) -> str:
    """The code line an item points at, stripped (an empty string when it cannot be read)."""
    try:
        lines = (root / item.file).read_text(encoding="utf-8").splitlines()
        return lines[item.line - 1].strip() if 0 < item.line <= len(lines) else ""
    except OSError:
        return ""


# The labels the agent-callgraph fixture's library calls get: (symbol suffix, operation, returns external data, data arguments).
FIXTURE_LABELS = [("astream", "llm_call", True, ["0"]), ("bind_tools", "tool_binding", False, []),
                  ("query_points", "vector_query", True, ["query"]), ("fetchrow", "db_read", True, ["0"]),
                  ("APIRouter.post", "route", False, []), ("APIRouter.get", "route", False, []),
                  ("Connection.fetch", "db_read", True, ["0"]), ("Connection.execute", "db_write", False, ["0"]),
                  ("SystemMessage", "prompt_build", False, ["content"]), ("HumanMessage", "prompt_build", False, ["content"]),
                  ("ToolMessage", "prompt_build", False, ["content"]), ("Logger.info", "log", False, [])]  # fmt: skip


def label_from(rules: list[tuple[str, str, bool, list[str]]]) -> Decide:
    """An agent that labels library calls by symbol suffix, classifies each package with a quote of its first use
    site (fastapi as an HTTP server, anything else as an LLM client), says no repo function is a check, and leaves
    agent judgements unanswered."""

    def decide(item: PendingItem) -> dict[str, Any] | None:
        if item.kind == "label_call":
            symbol = item.subject.split(" ", 1)[1]
            op, ext, args = next(((o, e, a) for k, o, e, a in rules if symbol.endswith(k)), ("none", False, []))
            return {"operation": op, "returns_external_data": ext, "data_arguments": args, "confidence": 0.9}
        if item.kind == "role":
            return {"role": "none"}
        return None

    return decide


def with_classification(root: Path, decide: Decide) -> Decide:
    """`decide`, plus package classification backed by a quote of the first use site's line."""

    def wrapped(item: PendingItem) -> dict[str, Any] | None:
        if item.kind == "classify_package":
            quote = site_line(root, item)[:20]
            tag = "http_server" if item.subject.endswith(":fastapi") else "llm_client"
            caps = [{"tag": tag, "proposed_tag": "", "why": "x", "quote": quote}] if len(quote) >= 4 else []
            return {"summary": "x", "capabilities": caps, "confidence": 0.9}
        return decide(item)

    return wrapped


_SITES = re.compile(r"^(D\d+) \| [^|]+\| can reach: (.*)$", re.M)


def judge_agents(decide: Decide, step_limit: str = "range(MAX_STEPS)", agent: bool = True, deferral: str = "save_pending(name, args)",
                 roles: Callable[[str], str] | None = None) -> Decide:
    """`decide`, plus answers to `agent` items: a loop's call sites get a role from what they can reach."""
    pick = roles or (lambda reach: "gate" if "confirm_first" in reach else "runs_tool" if ("search" in reach or "delete_row" in reach) else "other")

    def wrapped(item: PendingItem) -> dict[str, Any] | None:
        if item.kind == "agent":
            dispatch = [{"id": sid, "role": pick(reach)} for sid, reach in _SITES.findall(item.detail)]
            return {"is_agent_loop": agent, "step_limit_quote": step_limit, "bounded": True, "deferral_quote": deferral,
                    "dispatch": dispatch, "confidence": 0.9}  # fmt: skip
        return decide(item)

    return wrapped


def judge_says(verdict: str, quote: str = "", confidence: float = 0.9) -> Decide:
    """An agent that gives every `judge` item the same verdict (`mitigated` needs a quote from the code shown)."""

    def decide(item: PendingItem) -> dict[str, Any] | None:
        return {"verdict": verdict, "mitigation_quote": quote, "confidence": confidence} if item.kind == "judge" else None

    return decide


def l2_with_agent(store: Any, root: Path, decide: Decide, answers: AnswerStore | None = None, **kwargs: Any) -> Any:
    """Run the checks, answer the items they list (`judge`, and any other kind `decide` covers), and run them again.

    Returns the second run's result (an `L2Result`), which applies the answers with the engine's own checks."""
    from vibesecure.l2 import run_l2

    answers = answers if answers is not None else AnswerStore()
    # The first pass runs on a copy: a real scan applies the agent's answers to a fresh graph on the next scan, so
    # nothing the unanswered pass stored (an unjudged finding) may linger in the graph the answers are applied to.
    scratch = SqliteGraphStore()
    store._db.backup(scratch._db)  # noqa: SLF001 - a test helper copying the store's own database
    first = run_l2(scratch, root, answers=answers, **kwargs)
    for item in first.pending:
        reply = decide(item)
        if reply is not None and answers.get(item.id, item.kind) is None:
            answers.submit(item.id, item.kind, reply)
    return run_l2(store, root, answers=answers, **kwargs)


def fixture_agent(root: Path, rules: list[tuple[str, str, bool, list[str]]], packages: dict[str, str],
                  agent_reply: dict[str, Any] | None = None) -> Decide:
    """An agent for a fixture repo: labels calls by symbol, classifies the packages named in `packages` (quoting the
    first use site's line), says no repo function is a check, and gives `agent_reply` to every `agent` item (none: left
    unanswered)."""
    label = label_from(rules)

    def decide(item: PendingItem) -> dict[str, Any] | None:
        if item.kind == "classify_package":
            tag, quote = packages.get(item.subject.split(":", 1)[1], ""), site_line(root, item)[:20]
            caps = [{"tag": tag, "proposed_tag": "", "why": "x", "quote": quote}] if tag and len(quote) >= 4 else []
            return {"summary": "x", "capabilities": caps, "confidence": 0.9}
        if item.kind == "agent":
            return agent_reply
        return label(item)

    return decide
