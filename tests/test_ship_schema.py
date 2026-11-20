"""Ship's checklist and records: the fixed items as decided on 2026-11-20, and the rules that keep a result, a concern and
a dismissal consistent."""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from vibesecure.improve.checklist import BY_ID, CHECKLIST
from vibesecure.schema.ship import (
    AgentConcern,
    BlockCondition,
    ChecklistItem,
    How,
    ItemResult,
    ItemState,
    Section,
    Severity,
)


def test_the_checklist_is_the_approved_items_with_the_later_changes() -> None:
    ids = [i.id for i in CHECKLIST]
    assert ids == (
        [f"W{n}" for n in range(1, 15)] + [f"A{n}" for n in range(1, 12)] + ["I1", "I2", "I3", "I5", "I6", "I7"]
    )
    # the kill switch, secret rotation, and Supabase and Vercel config (one item each for the two, as they differ in
    # severity: an open table blocks, a Vercel issue warns)
    assert {"A11", "I7", "W13", "W14"} <= BY_ID.keys()
    assert "A12" not in BY_ID  # the EU AI Act disclosure was dropped
    assert "I4" not in BY_ID  # IaC misconfiguration was dropped with Trivy (2026-11-20)


def test_severities_follow_the_decisions() -> None:
    blocks = {i.id for i in CHECKLIST if i.severity is Severity.BLOCKS}
    assert blocks == {"W1", "W2", "W4", "W6", "W7", "W8", "W11", "W13", "A1", "A2", "A5", "A6", "I1", "I5", "I7"}
    assert BY_ID["A3"].block_if is BlockCondition.UNAUTHENTICATED
    assert BY_ID["A11"].block_if is BlockCondition.AGENT_CAN_ACT


def test_the_live_probes_are_used_only_where_decided() -> None:
    assert {i.id for i in CHECKLIST if How.SUPABASE in i.how} == {"W13"}
    assert {i.id for i in CHECKLIST if How.URL in i.how} == {"W4", "W5", "W6", "W7", "W8", "W9", "W10"}
    assert BY_ID["W5"].how == [How.URL, How.CODE]  # the URL first, else the code


def test_an_item_rejects_inconsistent_fields() -> None:
    base = {"id": "W1", "section": "web", "title": "t", "how": ["code"], "severity": "blocks"}
    ChecklistItem.model_validate(base)
    with pytest.raises(ValidationError, match="block_if"):
        ChecklistItem.model_validate({**base, "severity": "blocks_if"})
    with pytest.raises(ValidationError, match="scanners"):
        ChecklistItem.model_validate({**base, "how": ["scanner"]})
    with pytest.raises(ValidationError, match="OWASP"):
        ChecklistItem.model_validate({**base, "owasp": ["LLM99"]})
    with pytest.raises(ValidationError, match="section"):
        ChecklistItem.model_validate({**base, "section": Section.AI})


def test_only_a_failed_item_blocks_and_the_agent_needs_a_quote() -> None:
    ok = ItemResult(item="A5", state=ItemState.FAILED, blocks=True, by=How.AGENT, reason="r",
                    quotes=[{"file": "app.py", "quote": "def refund("}])  # type: ignore[list-item]
    assert ok.blocks
    with pytest.raises(ValidationError, match="only a failed item"):
        ItemResult(item="A5", state=ItemState.PASSED, blocks=True, by=How.CODE, reason="r")
    with pytest.raises(ValidationError, match="quote"):
        ItemResult(item="A5", state=ItemState.PASSED, by=How.AGENT, reason="r")
    with pytest.raises(ValidationError, match="names what settled it"):
        ItemResult(item="W4", state=ItemState.NOT_CHECKED, by=How.URL, reason="no URL given")
    ItemResult(item="W4", state=ItemState.NOT_CHECKED, reason="no URL given")


def test_a_concern_needs_a_quote_and_only_a_blocker_can_be_dismissed() -> None:
    quote = [{"file": "app.py", "quote": "x"}]
    with pytest.raises(ValidationError):
        AgentConcern.model_validate({"id": "c1", "title": "t", "explanation": "e", "quotes": []})
    with pytest.raises(ValidationError, match="only a blocking"):
        AgentConcern.model_validate(
            {"id": "c1", "title": "t", "explanation": "e", "quotes": quote, "dismissed": {"reason": "ok", "at": "2026"}}
        )
    AgentConcern.model_validate(
        {"id": "c1", "title": "t", "explanation": "e", "quotes": quote, "blocking": True,
         "dismissed": {"reason": "internal tool only", "at": "2026-11-20T10:00:00Z"}}
    )
