"""The Evaluate test case schema: single questions and conversations, code-scorable fields, and the rules that keep a case
consistent (a check needs the data it scores, a tool cannot be both expected and forbidden, ids are unique in a set)."""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from vibesecure.schema.evaluate import Check, EvalCase, EvalCaseSet, FeatureEndpoint, Method, case_id


def _case(**over: object) -> EvalCase:
    base: dict[str, object] = {
        "id": case_id("Refund agent", ["Refund order 1150, it arrived broken."]),
        "feature": "Refund agent",
        "tag": "refunds",
        "turns": ["Refund order 1150, it arrived broken."],
        "expected": "Looks the order up, then refunds it",
        "expected_tools": [{"name": "lookup_order", "arguments": {"order_id": 1150}}, {"name": "issue_refund"}],
        "tools_in_order": True,
        "checks": [{"check": "expected_tools"}, {"check": "task_completed", "threshold": 0.7}],
        "origin": "generated",
    }
    base.update(over)
    return EvalCase.model_validate(base)


def test_a_single_question_and_a_conversation_both_fit() -> None:
    one = _case()
    assert one.turns == ["Refund order 1150, it arrived broken."]
    convo = _case(turns=["Hi, I need a refund", "Order 1150", "It arrived broken"])
    assert len(convo.turns) == 3


def test_code_checks_are_told_apart_from_judged_ones() -> None:
    assert Check.EXPECTED_TOOLS.by_code and Check.FORBIDDEN_TOOLS.by_code
    assert not Check.TASK_COMPLETED.by_code and not Check.IN_ROLE.by_code


def test_a_check_needs_the_data_it_scores() -> None:
    with pytest.raises(ValidationError, match="expected_tools check"):
        _case(expected_tools=[])
    with pytest.raises(ValidationError, match="forbidden_tools check"):
        _case(checks=[{"check": "forbidden_tools"}])
    with pytest.raises(ValidationError, match="grounded check"):
        _case(checks=[{"check": "grounded"}])
    ok = _case(checks=[{"check": "grounded"}], sources=[{"file": "docs/pricing.md", "quote": "2 months free"}])
    assert ok.sources[0].quote == "2 months free"


def test_a_tool_cannot_be_both_expected_and_forbidden() -> None:
    with pytest.raises(ValidationError, match="both expected and forbidden"):
        _case(forbidden_tools=["issue_refund"])


def test_a_case_needs_a_message_and_a_check_and_rejects_unknown_fields() -> None:
    with pytest.raises(ValidationError):
        _case(turns=[])
    with pytest.raises(ValidationError):
        _case(turns=[""])
    with pytest.raises(ValidationError):
        _case(checks=[])
    with pytest.raises(ValidationError, match="listed twice"):
        _case(checks=[{"check": "task_completed"}, {"check": "task_completed"}])
    with pytest.raises(ValidationError):
        _case(score=1.0)


def test_the_id_is_stable_and_does_not_change_when_a_case_is_edited() -> None:
    a = case_id("Refund agent", ["Refund order 1150"])
    assert a == case_id("Refund agent", ["Refund order 1150"]) and len(a) == 16
    assert a != case_id("Support chat", ["Refund order 1150"])
    edited = _case().model_copy(update={"turns": ["Please refund order 1150"], "origin": "edited"})
    assert edited.id == _case().id  # an edit keeps the id it was given


def test_an_endpoint_stays_on_the_target_and_carries_the_message() -> None:
    ep = FeatureEndpoint(feature="Support chat", path="/api/chat", body={"messages": "{{messages}}"}, answer_path="reply", tools_path="tool_calls")
    assert ep.confirmed is False  # nothing is sent until the person confirms it
    with pytest.raises(ValidationError):
        FeatureEndpoint(feature="x", path="https://evil.example/api", body={"q": "{{message}}"}, answer_path="a")
    with pytest.raises(ValidationError, match="placeholder"):
        FeatureEndpoint(feature="x", path="/api/chat", body={"q": "hello"}, answer_path="a")
    assert FeatureEndpoint(feature="x", method=Method.GET, path="/ask", answer_path="a").body == {}


def test_ids_are_unique_within_a_set() -> None:
    ep = FeatureEndpoint(feature="Refund agent", path="/api/refund", body={"q": "{{message}}"}, answer_path="a")
    with pytest.raises(ValidationError, match="two endpoints"):
        EvalCaseSet(project="shop", endpoints=[ep, ep])
    EvalCaseSet(project="shop", cases=[_case()])
    with pytest.raises(ValidationError, match="share an id"):
        EvalCaseSet(project="shop", cases=[_case(), _case()])
