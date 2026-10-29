"""Answers from the user's coding agent to the scan's pending items (front door, phase 5).

A scan without a model lists the judgements it could not make (l1/pending.py). The user's own
coding agent reads the code, answers an item through `vibesecure review answer` (or the MCP
server), and the next scan reads the answer back. The agent is a source like a model: its answer
has the same schema as a model's, every claim that can be checked is checked against the code when
the answer is *used* (a quoted line exists in the code with comments removed, an argument name is
seen at a call site), confidence is capped, and what it produces is tagged `agent`.

Answers live in `agent-answers.json` in the scan's output directory, keyed by the item id. The id
is built from names, never line numbers, so an answer still matches after unrelated edits. A repeat
scan reads the same file, so it repeats the same answers: nothing is asked of a model again.

The agent is untrusted like any other reader: it gets no power a model would not have. It cannot
remove a finding without quoting code that prevents the problem, and it cannot add a capability the
code does not support.
"""

import json
from collections.abc import Mapping
from pathlib import Path
from typing import Literal

from pydantic import ValidationError

from vibesecure.l1.capabilities import Capability
from vibesecure.schema.evidence import Frozen

ANSWERS_FILE = "agent-answers.json"
PENDING_FILE = "pending.json"
AGENT_CONFIDENCE_CAP = 0.7  # as for a model's role label: an agent has read the code, not run it

Operation = Literal[
    "llm_call", "embedding", "model_config", "tool_binding", "tool_definition", "agent_run",
    "prompt_build", "vector_query", "vector_write", "mcp_client", "mcp_server", "code_exec",
    "shell", "deserialize", "http_request", "db_read", "db_write", "file_read", "file_write",
    "secret_read", "auth_check", "route", "dependency", "queue", "log", "none",
    "validate", "sanitise", "authorize", "rate_limit", "sandbox", "crypto", "spawn_task", "lock", "atomic_op",
]  # fmt: skip
Failure = Literal["raises", "returns_false", "returns_nothing", "unknown"]
Neutralises = Literal["sql", "html", "shell", "path", "filename", "url", "prompt", "other"]
Role = Literal["identity_check", "authorization", "validator", "sanitiser", "none"]


class LabelAnswer(Frozen):
    """What calling a library function does (item kind `label_call`)."""

    operation: Operation
    returns_external_data: bool = False
    data_arguments: list[str] = []
    failure: Failure = "unknown"
    neutralises: list[Neutralises] = []
    confidence: float = 0.5


class RoleAnswer(Frozen):
    """Whether a repo function is a check (item kind `role`). A role needs a quoted line of code."""

    role: Role
    evidence_quote: str = ""
    failure: Failure = "unknown"
    neutralises: list[Neutralises] = []
    confidence: float = 0.5
    by: Literal["agent", "model"] = "agent"  # the model, when the scan asked it itself because a check met this function (D10 option B)


class JudgeAnswer(Frozen):
    """A verdict on one possible finding (item kind `judge`). `mitigated` needs a quoted line."""

    verdict: Literal["confirmed", "mitigated", "unclear"]
    mitigation_quote: str = ""
    confidence: float = 0.5


class ClassifyClaim(Frozen):
    tag: Capability
    proposed_tag: str = ""  # snake_case name when tag is "other", otherwise empty
    why: str = ""
    quote: str  # copied from the code that uses the package; the claim counts only if it is found there


class ClassifyAnswer(Frozen):
    """What a package is used for in this repo (item kind `classify_package`). Code-backed claims only."""

    summary: str = ""
    capabilities: list[ClassifyClaim]
    confidence: float = 0.5


class ResolveAnswer(Frozen):
    """Which repo function(s) a call runs (item kind `resolve_call`). Targets must be repo functions the
    scan knows; the quote must be in the call's code or a target's first line. `by` says who answered:
    the user's coding agent, or the model the scan asked itself once a check was blocked (D3 option A)."""

    targets: list[str]
    evidence_quote: str = ""
    confidence: float = 0.5
    by: Literal["agent", "model"] = "agent"


SCHEMAS: dict[str, type[Frozen]] = {
    "label_call": LabelAnswer, "role": RoleAnswer, "judge": JudgeAnswer, "classify_package": ClassifyAnswer, "resolve_call": ResolveAnswer,
}  # fmt: skip
# Kinds that exist as pending items but cannot be answered yet: the scan has no way to use the answer.
UNSUPPORTED: tuple[str, ...] = ()


class AnswerRejected(ValueError):
    """The answer does not fit the item's schema, or is for an item that cannot be answered."""


class AnswerStore:
    """The agent's answers, validated against the item's schema when they come in."""

    def __init__(self, path: Path | None = None) -> None:
        self.path = path
        self._answers: dict[str, tuple[str, Frozen]] = {}
        if path is not None and path.is_file():
            try:
                raw = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                raw = {}
            for item_id, entry in (raw.items() if isinstance(raw, dict) else ()):
                kind = entry.get("kind") if isinstance(entry, dict) else None
                schema = SCHEMAS.get(kind) if isinstance(kind, str) else None
                if schema is None:
                    continue
                try:
                    self._answers[item_id] = (str(kind), schema.model_validate(entry.get("answer")))
                except ValidationError:
                    continue  # a hand-edited or stale entry is ignored, never half-used

    @classmethod
    def in_dir(cls, out_dir: Path) -> "AnswerStore":
        return cls(out_dir / ANSWERS_FILE)

    def __len__(self) -> int:
        return len(self._answers)

    def get(self, item_id: str, kind: str) -> Frozen | None:
        entry = self._answers.get(item_id)
        return entry[1] if entry is not None and entry[0] == kind else None

    def label(self, package: str, symbol: str) -> LabelAnswer | None:
        answer = self.get(f"label:{package}:{symbol}", "label_call")
        return answer if isinstance(answer, LabelAnswer) else None

    def role(self, function: str) -> RoleAnswer | None:
        answer = self.get(f"role:{function}", "role")
        return answer if isinstance(answer, RoleAnswer) else None

    def classification(self, package_key: str) -> ClassifyAnswer | None:
        answer = self.get(f"classify:{package_key}", "classify_package")
        return answer if isinstance(answer, ClassifyAnswer) else None

    def resolution(self, function: str, callee: str) -> ResolveAnswer | None:
        answer = self.get(f"resolve:{function}:{callee}", "resolve_call")
        return answer if isinstance(answer, ResolveAnswer) else None

    def judge(self, check_id: str, subject: str) -> JudgeAnswer | None:
        answer = self.get(f"judge:{check_id}:{subject}", "judge")
        return answer if isinstance(answer, JudgeAnswer) else None

    def submit(self, item_id: str, kind: str, answer: Mapping[str, object]) -> Frozen:
        """Check an answer's shape and keep it. Whether its quotes are in the code is checked when
        the next scan uses it: the code is what decides, not this file."""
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
        if self.path is None:
            return
        self.path.parent.mkdir(parents=True, exist_ok=True)
        body = {i: {"kind": k, "answer": a.model_dump()} for i, (k, a) in sorted(self._answers.items())}
        self.path.write_text(json.dumps(body, indent=1, sort_keys=True), encoding="utf-8")


def answerable_kinds() -> tuple[str, ...]:
    return tuple(SCHEMAS)


def schema_text(kind: str) -> str:
    """The JSON schema of an answer, as shown to the agent with the item."""
    schema = SCHEMAS[kind]
    return json.dumps(schema.model_json_schema(), indent=1)


__all__ = [
    "ANSWERS_FILE", "AGENT_CONFIDENCE_CAP", "PENDING_FILE", "AnswerRejected", "AnswerStore", "ClassifyAnswer", "ClassifyClaim", "JudgeAnswer", "LabelAnswer", "ResolveAnswer", "RoleAnswer",
    "SCHEMAS", "UNSUPPORTED", "answerable_kinds", "schema_text",
]  # fmt: skip
