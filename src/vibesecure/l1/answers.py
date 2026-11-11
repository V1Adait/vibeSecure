"""Answers from the user's coding agent to the scan's review items.

The scan draws the map and picks the areas worth reasoning about (l2/assumptions.py). The user's own
coding agent hands each area to a subagent, which answers through `vibesecure review` (or the MCP
server). The agent is a source like a model: its answer has a strict schema, every claim that can be
checked is checked against the code (a quoted line exists in the code with comments removed),
confidence is capped, and what it produces is tagged `agent`.

Answers live in `agent-answers.json` in the scan's output directory, keyed by the item id. The id
is built from names, never line numbers, so an answer still matches after unrelated edits. A repeat
scan reads the same file, so it repeats the same answers: nothing is asked again.

The agent is untrusted like any other reader. It cannot remove a claim without quoting code that
stops the attack, and it cannot make a finding without quoted code for every step.
"""

import json
from collections.abc import Mapping
from pathlib import Path
from typing import Literal

from pydantic import ValidationError

from vibesecure.schema.evidence import Frozen

ANSWERS_FILE = "agent-answers.json"
PENDING_FILE = "pending.json"
AGENT_CONFIDENCE_CAP = 0.7  # an agent has read the code, not run it
MAX_NAME = 60
MAX_SUMMARY = 200


class RefuteAnswer(Frozen):
    """An attempt to refute a claim (item kind `refute`). A refutation counts only with the quoted code that stops
    the attack, found in the code shown with comments removed."""

    refuted: bool
    stopping_quote: str = ""
    why: str = ""
    confidence: float = 0.5


class Assumption(Frozen):
    """One assumption the code makes to be safe, and the minion's decision about it (item kind `assumptions`)."""

    statement: str
    relied_on_quote: str = ""  # a line that depends on it
    holds_if: str = ""  # what would have to be true in the code for it to hold
    breaks_if: str = ""  # what an attacker would do to make it false
    verdict: Literal["holds", "violable", "unknown"]
    holds_quote: str = ""  # holds: the line that makes it true
    attack: str = ""  # violable: the steps an attacker takes
    step_quotes: list[str] = []  # violable: one line of code for each step
    weakness: str = ""  # violable: a short name for the kind of weakness, any name
    severity: Literal["critical", "high", "medium", "low"] = "medium"
    confidence: float = 0.5


class AssumptionsAnswer(Frozen):
    """How one area of the repo works and what it assumes (item kind `assumptions`): reasoning-driven discovery. Every
    quote must be copied from the code shown; code checks each one with comments removed (l2/assumptions.py)."""

    map: str = ""  # who can reach this code, what it trusts, where each trust comes from
    assumptions: list[Assumption] = []
    references: list[str] = []  # public sources looked up on the web: never evidence


class PartDescription(Frozen):
    """A readable name and one sentence for one part of the map (item kind `describe`). `id` is copied from the task."""

    id: str
    name: str
    summary: str = ""


class DescribeAnswer(Frozen):
    """Names and one-line descriptions for the parts of the map. Optional: the map draws from path names without them.
    They are shown as text only, cut to a fixed length, and change nothing but the labels."""

    parts: list[PartDescription] = []


SCHEMAS: dict[str, type[Frozen]] = {"assumptions": AssumptionsAnswer, "refute": RefuteAnswer, "describe": DescribeAnswer}
UNSUPPORTED: tuple[str, ...] = ()


class AnswerRejected(ValueError):
    """The answer does not fit the item's schema, or is for an item that cannot be answered."""


def _load(path: Path | None) -> dict[str, tuple[str, Frozen]]:
    """Answers from a JSON file of {key: {"kind", "answer"}}; an entry that no longer fits its schema is skipped."""
    out: dict[str, tuple[str, Frozen]] = {}
    if path is None or not path.is_file():
        return out
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        raw = {}
    for key, entry in (raw.items() if isinstance(raw, dict) else ()):
        kind = entry.get("kind") if isinstance(entry, dict) else None
        schema = SCHEMAS.get(kind) if isinstance(kind, str) else None
        if schema is None:
            continue  # an answer of a kind this version no longer asks for
        try:
            out[key] = (str(kind), schema.model_validate(entry.get("answer")))
        except ValidationError:
            continue  # a hand-edited or stale entry is ignored, never half-used
    return out


def _save(path: Path, answers: dict[str, tuple[str, Frozen]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    body = {i: {"kind": k, "answer": a.model_dump()} for i, (k, a) in sorted(answers.items())}
    path.write_text(json.dumps(body, indent=1, sort_keys=True), encoding="utf-8")


class AnswerStore:
    """The agent's answers, validated against the item's schema when they come in."""

    def __init__(self, path: Path | None = None) -> None:
        self.path = path
        self._answers = _load(path)

    @classmethod
    def in_dir(cls, out_dir: Path) -> "AnswerStore":
        return cls(out_dir / ANSWERS_FILE)

    def __len__(self) -> int:
        return len(self._answers)

    def get(self, item_id: str, kind: str) -> Frozen | None:
        entry = self._answers.get(item_id)
        return entry[1] if entry is not None and entry[0] == kind else None

    def refutation(self, claim: str) -> RefuteAnswer | None:
        answer = self.get(f"refute:{claim}", "refute")
        return answer if isinstance(answer, RefuteAnswer) else None

    def assumptions(self, area_id: str) -> AssumptionsAnswer | None:
        answer = self.get(f"assume:{area_id}", "assumptions")
        return answer if isinstance(answer, AssumptionsAnswer) else None

    def descriptions(self) -> dict[str, PartDescription]:
        """Part id -> its description, from every `describe` answer; text is cut to a fixed length."""
        out: dict[str, PartDescription] = {}
        for _, (kind, answer) in sorted(self._answers.items()):
            if kind == "describe" and isinstance(answer, DescribeAnswer):
                for part in answer.parts:
                    name, summary = " ".join(part.name.split())[:MAX_NAME], " ".join(part.summary.split())[:MAX_SUMMARY]
                    if name:
                        out[part.id] = PartDescription(id=part.id, name=name, summary=summary)
        return out

    def submit(self, item_id: str, kind: str, answer: Mapping[str, object]) -> Frozen:
        """Check an answer's shape and keep it. Whether its quotes are in the code is checked when it is used: the
        code is what decides, not this file."""
        if kind in UNSUPPORTED:
            raise AnswerRejected(f"items of kind {kind} cannot be answered yet")
        schema = SCHEMAS.get(kind)
        if schema is None:
            raise AnswerRejected(f"unknown item kind {kind!r}")
        try:
            parsed = schema.model_validate(dict(answer))
        except ValidationError as exc:
            raise AnswerRejected(f"the answer does not fit {kind}: {exc.errors()[0]['msg']} at {'.'.join(str(p) for p in exc.errors()[0]['loc'])}") from exc
        self._answers[item_id] = (kind, parsed)
        self.save()
        return parsed

    def save(self) -> None:
        if self.path is not None:
            _save(self.path, self._answers)


def answerable_kinds() -> tuple[str, ...]:
    return tuple(SCHEMAS)


def schema_text(kind: str) -> str:
    """The JSON schema of an answer, as shown to the agent with the item."""
    return json.dumps(SCHEMAS[kind].model_json_schema(), indent=1)


__all__ = [
    "ANSWERS_FILE", "AGENT_CONFIDENCE_CAP", "PENDING_FILE", "Assumption", "AssumptionsAnswer", "AnswerRejected", "AnswerStore", "DescribeAnswer",
    "PartDescription", "RefuteAnswer", "SCHEMAS", "UNSUPPORTED", "answerable_kinds", "schema_text",
]  # fmt: skip
