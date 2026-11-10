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
# In the user's cache directory, not a scan's output. "-2": labels given before the operation meanings were shown with
# the question (2026-11-10) are not reused.
SHARED_FILE = "shared-answers-2.json"
SHARED_KINDS = ("label_call", "classify_package")  # answers about a package, the same in every repo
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


class LabelEntry(LabelAnswer):
    """One function of a package worksheet: `symbol` exactly as the worksheet lists it."""

    symbol: str


class LabelWorksheet(Frozen):
    """The labels for one package's functions (item kind `label_package`, one worksheet per package for one subagent;
    coverage decision 3). `review answer` stores each entry as that function's `label_call` answer, so the scan and
    the shared cache read it exactly as before. Functions left out stay waiting."""

    labels: list[LabelEntry]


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


class DispatchRole(Frozen):
    id: str  # a site marker from the item's detail: D1, D2...
    role: Literal["runs_tool", "gate", "other"]


class AgentAnswer(Frozen):
    """Whether a loop, or a model call handed tools, is an agent (item kind `agent`). Quotes count only when found
    in the code shown; an unfound step-limit quote means the loop is treated as unbounded."""

    is_agent_loop: bool
    step_limit_quote: str = ""
    bounded: bool = False
    deferral_quote: str = ""
    dispatch: list[DispatchRole] = []  # loops only: the role of each call site listed in the item's detail
    confidence: float = 0.5


class PathAnswer(Frozen):
    """The fixed questions about one way in -> dangerous operation path (item kind `review_path`), answered in order.
    Every quote must be copied from the code shown; code checks each one with comments removed (l2/paths.py)."""

    designed_feature: bool = False  # 1. a designed feature doing what it says (a CLI that runs the command it is given)
    designed_feature_quote: str = ""
    reachable_in_production: bool = True  # 2. production code reaches it, not only tests
    attacker_controls_input: bool = True  # 3. the trust label is code's; challenging it needs trust_challenge_quote
    trust_challenge_quote: str = ""
    defence: Literal["none", "partial", "stops_it"] = "none"  # 4. a defence on the way that really stops it, read in the code shown
    defence_quote: str = ""
    gain: str = ""  # 5. what the attacker gains that they did not have
    verdict: Literal["vulnerable", "not_vulnerable", "unclear"]
    mechanism: str = ""  # how the attack works, in one or two sentences
    step_quotes: list[str] = []  # the lines of each step, from the way in to the operation
    confidence: float = 0.5
    # Function ids (as the item names them, file.py::name) whose code is needed to decide: a check, validator or
    # approval that lives outside the code shown. Code checks each id exists; its code is shown in the next round.
    need_code: list[str] = []


class RefuteAnswer(Frozen):
    """An attempt to refute a claim about a path (item kind `refute`). A refutation counts only with the quoted code
    that stops the attack, found in the code shown with comments removed."""

    refuted: bool
    stopping_quote: str = ""
    why: str = ""
    confidence: float = 0.5
    need_code: list[str] = []  # as for PathAnswer: function ids whose code is needed to decide


RuleAbout = Literal[
    "db_read", "db_write", "file_read", "file_write", "shell", "code_exec", "deserialize", "http_request", "mcp_client",
    "queue", "vector_query", "vector_write", "secret_read", "other",
]  # fmt: skip


class PromptRule(Frozen):
    """One rule a prompt states (coverage decision 5): the sentence copied from the prompt, the operation it is meant
    to stop or hold back, and the line of code that enforces it, copied from a T or O block ("" when nothing does)."""

    rule_quote: str
    about: RuleAbout
    enforced_by_quote: str = ""
    confidence: float = 0.5


class PromptRulesAnswer(Frozen):
    """Every rule one prompt states (item kind `prompt_rules`); an empty list says the prompt states none."""

    rules: list[PromptRule]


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


class CodeRequest(Frozen):
    """The code an agent asked to see for one path item, kept across its answers (an answer replaces the last one, the
    request does not): `ids` every function asked for so far, `fresh` the ones the latest answer added."""

    ids: list[str] = []
    fresh: list[str] = []


SCHEMAS: dict[str, type[Frozen]] = {
    "label_call": LabelAnswer, "role": RoleAnswer, "judge": JudgeAnswer, "classify_package": ClassifyAnswer, "resolve_call": ResolveAnswer,
    "agent": AgentAnswer, "review_path": PathAnswer, "refute": RefuteAnswer, "label_package": LabelWorksheet,
    "prompt_rules": PromptRulesAnswer, "assumptions": AssumptionsAnswer,
}  # fmt: skip
# What answers.json may hold: every answer kind, and the code requests kept beside path answers (never submitted directly).
STORED: dict[str, type[Frozen]] = {**SCHEMAS, "code_request": CodeRequest}
CODE_REQUEST_KINDS = ("review_path", "refute")
MAX_CODE_REQUESTS = 6
# Kinds that exist as pending items but cannot be answered yet: the scan has no way to use the answer.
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
        schema = STORED.get(kind) if isinstance(kind, str) else None
        if schema is None:
            continue
        try:
            out[key] = (str(kind), schema.model_validate(entry.get("answer")))
        except ValidationError:
            continue  # a hand-edited or stale entry is ignored, never half-used
    return out


def _save(path: Path, answers: dict[str, tuple[str, Frozen]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    body = {i: {"kind": k, "answer": a.model_dump()} for i, (k, a) in sorted(answers.items())}
    path.write_text(json.dumps(body, indent=1, sort_keys=True), encoding="utf-8")


def shared_version(package: str, version: str | None) -> str | None:
    """The version a package answer is shared under: the standard library's behaviour does not depend on a
    package version; any other package needs a known one, or the answer is not shared (one version's
    answer must never silently stand for another's)."""
    if package.startswith("stdlib:"):
        return "stdlib"
    return version or None


class SharedAnswers:
    """Package-level answers (`label_call`, `classify_package`) kept in the user's cache directory and reused by
    every later scan, keyed by item id and package version. They are the same in every repo; each use is still
    checked against that repo's code, exactly like an answer given for this scan."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self._answers = _load(path)

    @classmethod
    def in_dir(cls, cache_dir: Path) -> "SharedAnswers":
        return cls(cache_dir / SHARED_FILE)

    def get(self, item_id: str, version: str, kind: str) -> Frozen | None:
        entry = self._answers.get(f"{item_id}@{version}")
        return entry[1] if entry is not None and entry[0] == kind else None

    def put(self, item_id: str, version: str, kind: str, answer: Frozen) -> None:
        self._answers[f"{item_id}@{version}"] = (kind, answer)
        _save(self.path, self._answers)


class AnswerStore:
    """The agent's answers, validated against the item's schema when they come in. `shared`: the cache of
    package-level answers from earlier scans of any repo, read when this scan has no answer of its own."""

    def __init__(self, path: Path | None = None, shared: SharedAnswers | None = None) -> None:
        self.path = path
        self.shared = shared
        self._answers = _load(path)

    @classmethod
    def in_dir(cls, out_dir: Path, shared: SharedAnswers | None = None) -> "AnswerStore":
        return cls(out_dir / ANSWERS_FILE, shared)

    def __len__(self) -> int:
        return len(self._answers)

    def get(self, item_id: str, kind: str) -> Frozen | None:
        entry = self._answers.get(item_id)
        return entry[1] if entry is not None and entry[0] == kind else None

    def _package_answer(self, item_id: str, kind: str, version: str | None) -> Frozen | None:
        """This scan's answer, else the shared cache's for this package version (None: the version is unknown, never shared)."""
        own = self.get(item_id, kind)
        if own is not None or self.shared is None or version is None:
            return own
        return self.shared.get(item_id, version, kind)

    def label(self, package: str, symbol: str, version: str | None = None) -> LabelAnswer | None:
        answer = self._package_answer(f"label:{package}:{symbol}", "label_call", shared_version(package, version))
        return answer if isinstance(answer, LabelAnswer) else None

    def role(self, function: str) -> RoleAnswer | None:
        answer = self.get(f"role:{function}", "role")
        return answer if isinstance(answer, RoleAnswer) else None

    def classification(self, package_key: str, version: str | None = None) -> ClassifyAnswer | None:
        answer = self._package_answer(f"classify:{package_key}", "classify_package", shared_version(package_key, version))
        return answer if isinstance(answer, ClassifyAnswer) else None

    def resolution(self, function: str, callee: str) -> ResolveAnswer | None:
        answer = self.get(f"resolve:{function}:{callee}", "resolve_call")
        return answer if isinstance(answer, ResolveAnswer) else None

    def agent(self, subject: str) -> AgentAnswer | None:
        answer = self.get(f"agent:{subject}", "agent")
        return answer if isinstance(answer, AgentAnswer) else None

    def path_review(self, path_id: str) -> PathAnswer | None:
        answer = self.get(f"review:{path_id}", "review_path")
        return answer if isinstance(answer, PathAnswer) else None

    def refutation(self, path_id: str) -> RefuteAnswer | None:
        answer = self.get(f"refute:{path_id}", "refute")
        return answer if isinstance(answer, RefuteAnswer) else None

    def code_request(self, item_id: str) -> CodeRequest | None:
        answer = self.get(f"code:{item_id}", "code_request")
        return answer if isinstance(answer, CodeRequest) else None

    def prompt_rules(self, prompt_id: str) -> PromptRulesAnswer | None:
        answer = self.get(f"rules:{prompt_id}", "prompt_rules")
        return answer if isinstance(answer, PromptRulesAnswer) else None

    def assumptions(self, area_id: str) -> AssumptionsAnswer | None:
        answer = self.get(f"assume:{area_id}", "assumptions")
        return answer if isinstance(answer, AssumptionsAnswer) else None

    def judge(self, check_id: str, subject: str) -> JudgeAnswer | None:
        answer = self.get(f"judge:{check_id}:{subject}", "judge")
        return answer if isinstance(answer, JudgeAnswer) else None

    def submit(self, item_id: str, kind: str, answer: Mapping[str, object], version: str | None = None) -> Frozen:
        """Check an answer's shape and keep it. Whether its quotes are in the code is checked when
        the next scan uses it: the code is what decides, not this file. A package-level answer with a
        known package version (`version`, as `pending.json` gives it) is also kept in the shared cache."""
        if kind in UNSUPPORTED:
            raise AnswerRejected(f"items of kind {kind} cannot be answered yet")
        if kind == "label_package":
            raise AnswerRejected("a worksheet is answered through `review answer`, which stores each function's label")
        schema = SCHEMAS.get(kind)
        if schema is None:
            raise AnswerRejected(f"unknown item kind {kind!r}")
        try:
            parsed = schema.model_validate(dict(answer))
        except ValidationError as exc:
            raise AnswerRejected(f"the answer does not fit {kind}: {exc.errors()[0]['msg']} at {'.'.join(str(p) for p in exc.errors()[0]['loc'])}") from exc
        self._answers[item_id] = (kind, parsed)
        if kind in CODE_REQUEST_KINDS:
            self._keep_request(item_id, list(getattr(parsed, "need_code", [])))
        self.save()
        if self.shared is not None and kind in SHARED_KINDS and version is not None:
            self.shared.put(item_id, version, kind, parsed)
        return parsed

    def _keep_request(self, item_id: str, asked: list[str]) -> None:
        """Add the ids this answer asks for to the item's request; the ones not asked before are its fresh ones."""
        before = self.code_request(item_id)
        ids = list(before.ids) if before is not None else []
        fresh = [i.strip() for i in dict.fromkeys(asked) if i.strip() and i.strip() not in ids][: max(0, MAX_CODE_REQUESTS - len(ids))]
        if before is not None or fresh:
            self._answers[f"code:{item_id}"] = ("code_request", CodeRequest(ids=[*ids, *fresh], fresh=fresh))

    def save(self) -> None:
        if self.path is not None:
            _save(self.path, self._answers)


def answerable_kinds() -> tuple[str, ...]:
    return tuple(SCHEMAS)


def schema_text(kind: str) -> str:
    """The JSON schema of an answer, as shown to the agent with the item."""
    schema = SCHEMAS[kind].model_json_schema()
    # A name alone is guessed at: the second benchmark's minions saw only the word `deserialize` and gave it to
    # json.loads, which made 618 false critical paths. The meanings travel with the schema, once per task file.
    if kind in ("label_call", "label_package"):
        from vibesecure.l1.labels import DEFINITIONS  # labels imports this module

        schema["operation_meanings"] = DEFINITIONS
    elif kind == "classify_package":
        from vibesecure.l1.capabilities import DEFINITIONS as CAPABILITIES

        schema["capability_meanings"] = {c.value: text for c, text in CAPABILITIES.items()}
    return json.dumps(schema, indent=1)


__all__ = [
    "ANSWERS_FILE", "AGENT_CONFIDENCE_CAP", "PENDING_FILE", "SHARED_FILE", "SHARED_KINDS", "SharedAnswers", "shared_version", "AgentAnswer", "Assumption", "AssumptionsAnswer", "AnswerRejected", "AnswerStore", "ClassifyAnswer", "CodeRequest", "PathAnswer", "PromptRule", "PromptRulesAnswer", "RefuteAnswer", "DispatchRole", "ClassifyClaim", "JudgeAnswer", "LabelAnswer", "LabelEntry", "LabelWorksheet", "ResolveAnswer", "RoleAnswer",
    "SCHEMAS", "STORED", "UNSUPPORTED", "answerable_kinds", "schema_text",
]  # fmt: skip
