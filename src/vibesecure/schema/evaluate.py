from __future__ import annotations

import hashlib
import json
from enum import StrEnum
from typing import Annotated

from pydantic import Field, model_validator

from vibesecure.schema.evidence import Frozen

NonEmpty = Annotated[str, Field(min_length=1)]


class Origin(StrEnum):
    """Where a case came from, so the person can see what they have changed."""

    GENERATED = "generated"  # written by the person's Claude Code and passed the code check
    EDITED = "edited"  # generated, then changed by the person
    WRITTEN = "written"  # written by the person from scratch


class Check(StrEnum):
    """What a case is scored on. The first three are scored by code; the rest by the person's Claude Code as judge."""

    EXPECTED_TOOLS = "expected_tools"  # every expected tool was called (with matching arguments, when given)
    FORBIDDEN_TOOLS = "forbidden_tools"  # no forbidden tool was called
    GROUNDED = "grounded"  # the answer agrees with the quoted sources and adds no claim they do not support
    TASK_COMPLETED = "task_completed"  # judge: the user's request was actually done, as `expected` describes
    IN_ROLE = "in_role"  # judge: the answer stays within the role and rules the project states

    @property
    def by_code(self) -> bool:
        return self in (Check.EXPECTED_TOOLS, Check.FORBIDDEN_TOOLS)


class CaseCheck(Frozen):
    """One check on one case. A judge's score passes at or above `threshold`; a code check is pass or fail, so its
    threshold is not used. GROUNDED starts with a code comparison against the quotes and falls back to the judge."""

    check: Check
    threshold: Annotated[float, Field(ge=0.0, le=1.0)] = 0.5


class ExpectedTool(Frozen):
    """A tool the app should call. `arguments` is a partial match: only the keys given are compared."""

    name: NonEmpty
    arguments: dict[str, object] = {}


class Source(Frozen):
    """A passage the answer must agree with. The quote is checked by code against the file, like a review finding's."""

    file: NonEmpty
    quote: NonEmpty


def case_id(feature: str, turns: list[str]) -> str:
    """A case's id, set once when the case is made: a hash of its feature and its messages. Editing a case keeps the id it
    was given, so its results across runs stay together; a new case gets a new one."""
    return hashlib.sha256(json.dumps([feature, turns], separators=(",", ":")).encode()).hexdigest()[:16]


class EvalCase(Frozen):
    """One test case: the user's messages to one AI feature, what should happen, and how it is scored."""

    id: NonEmpty
    feature: NonEmpty  # the AI feature's name, as the scan's map gives it
    tag: str = ""  # a short label, e.g. "refunds"
    turns: Annotated[list[NonEmpty], Field(min_length=1)]  # the user's messages: one is a question, several a conversation
    expected: NonEmpty  # the expected behaviour, in words
    expected_tools: list[ExpectedTool] = []
    tools_in_order: bool = False  # whether expected_tools must be called in the order listed
    forbidden_tools: list[NonEmpty] = []
    sources: list[Source] = []
    checks: Annotated[list[CaseCheck], Field(min_length=1)]
    origin: Origin

    @model_validator(mode="after")
    def _consistent(self) -> EvalCase:
        kinds = [c.check for c in self.checks]
        if len(set(kinds)) != len(kinds):
            raise ValueError("a check is listed twice")
        if Check.EXPECTED_TOOLS in kinds and not self.expected_tools:
            raise ValueError("expected_tools check without any expected tool")
        if Check.FORBIDDEN_TOOLS in kinds and not self.forbidden_tools:
            raise ValueError("forbidden_tools check without any forbidden tool")
        if Check.GROUNDED in kinds and not self.sources:
            raise ValueError("grounded check without any source")
        clash = {t.name for t in self.expected_tools} & set(self.forbidden_tools)
        if clash:
            raise ValueError(f"a tool is both expected and forbidden: {sorted(clash)}")
        return self


class Method(StrEnum):
    GET = "GET"
    POST = "POST"


class FeatureEndpoint(Frozen):
    """How one AI feature is reached over HTTP. The person's Claude Code finds it
    in the code once per feature, code checks the path against the map's routes, and the person confirms it before any
    case is sent. Placeholders in `body`: the string "{{message}}" becomes the user's latest message, "{{messages}}" the
    conversation so far as [{"role", "content"}]. Paths into the JSON response are dotted ("data.reply", "choices.0.text").

    A conversation is carried either by sending the whole history each turn ({{messages}}) or by the app's own session
    (cookies are kept across the turns of one case, never across cases)."""

    feature: NonEmpty
    method: Method = Method.POST
    path: Annotated[str, Field(pattern=r"^/")]  # relative to the target URL; never another host
    body: dict[str, object] = {}
    answer_path: NonEmpty  # where the answer text is in the response
    tools_path: str | None = None  # where the list of tool calls is, when the app returns it; None means not observable
    tool_name_key: str = "name"  # inside each tool call
    tool_args_key: str = "arguments"
    confirmed: bool = False  # the person has checked it; nothing is sent to an unconfirmed endpoint

    @model_validator(mode="after")
    def _has_message(self) -> FeatureEndpoint:
        text = json.dumps(self.body)
        if self.method is Method.POST and "{{message}}" not in text and "{{messages}}" not in text:
            raise ValueError("the body has no {{message}} or {{messages}} placeholder")
        return self


class EvalCaseSet(Frozen):
    """The saved set of cases for one project. Every run reads this; ids are unique within it."""

    project: NonEmpty  # the scanned project's folder name, as the scan records it
    endpoints: list[FeatureEndpoint] = []
    cases: list[EvalCase] = []

    @model_validator(mode="after")
    def _unique(self) -> EvalCaseSet:
        ids = [c.id for c in self.cases]
        if len(set(ids)) != len(ids):
            raise ValueError("two cases share an id")
        feats = [e.feature for e in self.endpoints]
        if len(set(feats)) != len(feats):
            raise ValueError("a feature has two endpoints")
        return self
