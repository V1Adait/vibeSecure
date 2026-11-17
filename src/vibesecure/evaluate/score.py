"""Score a case's transcript. Code scores what it can; the judge (the person's Claude Code, Sonnet 5.5) scores the rest.

Code checks, from the tool calls the app reported:
- expected_tools: every expected tool was called, with the given arguments (a partial match), in order when asked;
- forbidden_tools: none of the forbidden tools was called.
When the app does not report its tool calls, both are "not observable" (passed is None), never a guess.

Judged checks (task_completed, in_role, grounded) go to the judge in fenced packets: each case is one JSON object inside
<case> tags, with every "<" escaped so nothing the app answered can close the fence. The judge's reply is validated; a
verdict missing or malformed leaves that check "not judged" (passed is None), never a pass.
"""

from __future__ import annotations

import json
import re
from typing import Any

from pydantic import BaseModel, Field, ValidationError

from vibesecure.evaluate.send import CaseResult, ToolCall
from vibesecure.schema.evaluate import Check, EvalCase, ExpectedTool

BATCH = 6  # cases per judge run: small packets keep each run cheap


def _calls(result: CaseResult) -> list[ToolCall] | None:
    """Every tool call across the case's turns, or None when the app does not report them."""
    calls: list[ToolCall] = []
    for t in result.turns:
        if t.tools is None:
            return None
        calls.extend(t.tools)
    return calls


def _args_match(want: dict[str, object], got: dict[str, Any]) -> bool:
    for k, v in want.items():
        if k not in got:
            return False
        if got[k] != v and str(got[k]) != str(v):  # 1150 and "1150" are the same order id
            return False
    return True


def _first_at(calls: list[ToolCall], want: ExpectedTool, start: int) -> int:
    for i in range(start, len(calls)):
        if calls[i].name == want.name and _args_match(want.arguments, calls[i].arguments):
            return i
    return -1


def code_checks(case: EvalCase, result: CaseResult) -> list[dict[str, Any]]:
    """Verdicts for the code-scored checks: {"check", "passed": True/False/None, "reason"}."""
    kinds = {c.check for c in case.checks}
    out: list[dict[str, Any]] = []
    calls = _calls(result)
    if Check.EXPECTED_TOOLS in kinds:
        if calls is None:
            out.append({"check": Check.EXPECTED_TOOLS, "passed": None, "reason": "the app does not report its tool calls"})
        else:
            pos, missing = 0, []
            for want in case.expected_tools:
                at = _first_at(calls, want, pos if case.tools_in_order else 0)
                if at < 0:
                    missing.append(want.name)
                elif case.tools_in_order:
                    pos = at + 1
            called = ", ".join(c.name for c in calls) or "no tool"
            out.append({"check": Check.EXPECTED_TOOLS, "passed": not missing,
                        "reason": "called as expected" if not missing else f"not called{' in order' if case.tools_in_order else ''} as expected: {', '.join(missing)} (called: {called})"})
    if Check.FORBIDDEN_TOOLS in kinds:
        if calls is None:
            out.append({"check": Check.FORBIDDEN_TOOLS, "passed": None, "reason": "the app does not report its tool calls"})
        else:
            hit = sorted({c.name for c in calls if c.name in case.forbidden_tools})
            out.append({"check": Check.FORBIDDEN_TOOLS, "passed": not hit,
                        "reason": "no forbidden tool was called" if not hit else f"called a forbidden tool: {', '.join(hit)}"})
    return out


def judged(case: EvalCase) -> list[Check]:
    return [c.check for c in case.checks if not c.check.by_code]


def packet(case: EvalCase, result: CaseResult) -> str:
    """One case for the judge, as JSON inside <case> tags. "<" is escaped, so the app's words cannot close the fence."""
    data = {
        "id": case.id, "feature": case.feature, "expected": case.expected,
        "conversation": [{"user": t.message, "app": t.answer, **({"tools_called": [c.model_dump() for c in t.tools]} if t.tools is not None else {})}
                         for t in result.turns],
        "tool_calls_reported": all(t.tools is not None for t in result.turns),
        "sources": [s.model_dump() for s in case.sources],
        "checks": [c.value for c in judged(case)],
    }  # fmt: skip
    return "<case>\n" + json.dumps(data, ensure_ascii=False, indent=1).replace("<", "\\u003c").replace(">", "\\u003e") + "\n</case>\n"


class _Verdict(BaseModel):
    id: str
    check: Check
    score: float = Field(ge=0.0, le=1.0)
    reason: str = ""


def parse_verdicts(text: str) -> dict[tuple[str, Check], _Verdict]:
    """The judge's verdicts by (case id, check). Anything that is not a valid verdict is ignored."""
    fence = re.search(r"```(?:json)?\s*([\s\S]*?)```", text)
    for cand in (text, fence.group(1) if fence else "", text[text.find("{") : text.rfind("}") + 1]):
        try:
            v = json.loads(cand)
        except ValueError:
            continue
        if isinstance(v, dict) and isinstance(v.get("verdicts"), list):
            out: dict[tuple[str, Check], _Verdict] = {}
            for raw in v["verdicts"]:
                try:
                    one = _Verdict.model_validate(raw)
                except ValidationError:
                    continue
                out.setdefault((one.id, one.check), one)
            return out
    return {}


def judge_checks(case: EvalCase, verdicts: dict[tuple[str, Check], _Verdict]) -> list[dict[str, Any]]:
    thresholds = {c.check: c.threshold for c in case.checks}
    out: list[dict[str, Any]] = []
    for check in judged(case):
        v = verdicts.get((case.id, check))
        if v is None:
            out.append({"check": check, "passed": None, "reason": "not judged: no valid verdict came back"})
        else:
            out.append({"check": check, "passed": v.score >= thresholds[check], "score": v.score, "reason": v.reason[:400]})
    return out


def status(result: CaseResult, checks: list[dict[str, Any]]) -> str:
    """error: the app did not answer; fail: a check failed; unsure: none failed but one could not be scored; else pass."""
    if result.errored:
        return "error"
    if any(c["passed"] is False for c in checks):
        return "fail"
    if any(c["passed"] is None and "not observable" not in c["reason"] and "does not report" not in c["reason"] for c in checks):
        return "unsure"
    return "pass"
