"""Ship's records: the readiness checklist, each item's result, the agent's checked concerns, and the person's marks.

Ship answers "is this safe to deploy?" (docs/decisions.md, 2026-11-20). Its checklist is fixed and written by us; every item
says how it is checked and whether a failure blocks the release, and ends passed, failed, not applicable or not checked.
Code's verdict rule reads only these items and the other phases' results; the person's Claude Code may add concerns, each
resting on quotes code checks, which the person can dismiss with a reason. Checklist results are not findings: turning a
failed item into a finding would change the finding schema, which is a decision.

Nothing here runs anything; the checklist itself is data in `vibesecure.improve.checklist`.
"""

from __future__ import annotations

from enum import StrEnum
from typing import Annotated

from pydantic import Field, model_validator

from vibesecure.l2.owasp import ALL as OWASP_IDS
from vibesecure.schema.evidence import Frozen

NonEmpty = Annotated[str, Field(min_length=1)]


class Section(StrEnum):
    WEB = "web"  # web and production config, mapped to OWASP ASVS and the web Top 10
    AI = "ai"  # AI controls, mapped to the OWASP LLM and Agentic Top 10
    INFRA = "infra"  # infrastructure, through the scanners we already run


class How(StrEnum):
    """How an item is checked. An item may use several, in the order listed (W5: the URL probe, else the code)."""

    CODE = "code"  # our own code reading the repository
    SCANNER = "scanner"  # a scanner we already run (OSV-Scanner, Trivy, zizmor, actionlint, Gitleaks)
    URL = "url"  # the read-only probe of the deployed URL, when the person gives one
    SUPABASE = "supabase"  # the opt-in row-count check as the anon user, when the person gives a Supabase URL and key
    AGENT = "agent"  # the person's Claude Code, with a quote code checks


class Severity(StrEnum):
    BLOCKS = "blocks"
    WARNS = "warns"
    BLOCKS_IF = "blocks_if"  # blocks when `block_if` holds for this app, warns otherwise


class BlockCondition(StrEnum):
    UNAUTHENTICATED = "unauthenticated"  # A3: the AI endpoint answers without a login
    AGENT_CAN_ACT = "agent_can_act"  # A5's condition: tools with side effects, or an agent acting on its own


class ChecklistItem(Frozen):
    """One fixed item. `id` is stable across releases (results compare across runs by it)."""

    id: Annotated[str, Field(pattern=r"^[WAI][0-9]{1,2}$")]
    section: Section
    title: NonEmpty  # what must hold, as a statement
    how: Annotated[list[How], Field(min_length=1)]
    severity: Severity
    block_if: BlockCondition | None = None
    owasp: list[NonEmpty] = []  # ids from l2/owasp.py
    scanners: list[NonEmpty] = []  # which scanners, when `how` includes SCANNER
    note: str = ""  # how the item is checked, in a line, when the title does not say

    @model_validator(mode="after")
    def _consistent(self) -> ChecklistItem:
        if (self.severity is Severity.BLOCKS_IF) != (self.block_if is not None):
            raise ValueError("block_if is given exactly when severity is blocks_if")
        if len(set(self.how)) != len(self.how):
            raise ValueError("a method is listed twice")
        if (How.SCANNER in self.how) != bool(self.scanners):
            raise ValueError("scanners are named exactly when the item is checked by a scanner")
        unknown = [o for o in self.owasp if o not in OWASP_IDS]
        if unknown:
            raise ValueError(f"unknown OWASP ids: {unknown}")
        expected = {"W": Section.WEB, "A": Section.AI, "I": Section.INFRA}[self.id[0]]
        if self.section is not expected:
            raise ValueError(f"{self.id} belongs in section {expected.value}")
        return self


class ItemState(StrEnum):
    PASSED = "passed"
    FAILED = "failed"
    NOT_APPLICABLE = "not_applicable"
    NOT_CHECKED = "not_checked"  # nothing could settle it (no URL given, the agent did not run, its quote failed)


class Quote(Frozen):
    """A passage of the repository an answer rests on. Code finds it in the file before it counts."""

    file: NonEmpty
    quote: NonEmpty


class ItemResult(Frozen):
    """One item's outcome in one run. `blocks` is the severity resolved for this app; it matters only when failed.
    `observations` are facts code or a probe recorded (a header seen, a status code, a row count), never row data."""

    item: Annotated[str, Field(pattern=r"^[WAI][0-9]{1,2}$")]
    state: ItemState
    blocks: bool = False
    by: How | None = None  # which method settled it; None only when not checked
    reason: NonEmpty
    quotes: list[Quote] = []
    observations: list[NonEmpty] = []

    @model_validator(mode="after")
    def _consistent(self) -> ItemResult:
        if self.blocks and self.state is not ItemState.FAILED:
            raise ValueError("only a failed item can block")
        if (self.by is None) != (self.state is ItemState.NOT_CHECKED):
            raise ValueError("a checked item names what settled it; a not-checked one does not")
        if self.by is How.AGENT and self.state in (ItemState.PASSED, ItemState.FAILED) and not self.quotes:
            raise ValueError("the agent settles an item only with a quote")
        return self


class Dismissal(Frozen):
    """The person's reason for dismissing an agent blocker, saved with the verdict."""

    reason: NonEmpty
    at: NonEmpty  # ISO 8601 time


class AgentConcern(Frozen):
    """Something the agent saw that the fixed items do not cover. It counts only with quotes code found; a blocking one
    turns "go" into "no-go (agent)" until the person dismisses it. It can never turn a no-go into a go."""

    id: NonEmpty
    title: NonEmpty
    explanation: NonEmpty
    quotes: Annotated[list[Quote], Field(min_length=1)]
    blocking: bool = False
    dismissed: Dismissal | None = None

    @model_validator(mode="after")
    def _only_blockers_dismissed(self) -> AgentConcern:
        if self.dismissed is not None and not self.blocking:
            raise ValueError("only a blocking concern can be dismissed")
        return self


class RotationMark(Frozen):
    """The person's mark that a key found in git history was rotated (decided 2026-11-20, option A). Holds Gitleaks'
    fingerprint, never the key. A key still in the working tree fails the item whatever the mark says."""

    fingerprint: NonEmpty
    at: NonEmpty  # ISO 8601 time


class HitVerdict(StrEnum):
    REFUTED = "refuted"  # the app never uses the package where the advisory bites: the hit is dropped and listed
    CONFIRMED = "confirmed"  # the agent quotes where the app imports or calls it: the hit blocks


class DependencyVerdict(Frozen):
    """The agent's answer on one I1 hit (decided 2026-11-20). It counts only when code finds every quote; a hit with no
    counted verdict stays a warning."""

    finding: NonEmpty  # the OSV finding's stable id
    verdict: HitVerdict
    reason: NonEmpty
    quotes: Annotated[list[Quote], Field(min_length=1)]


class Verdict(StrEnum):
    GO = "go"
    NO_GO = "no_go"  # code's rule: cannot be dismissed
    NO_GO_AGENT = "no_go_agent"  # only the agent's checked blockers stand in the way
    NOT_READY = "not_ready"  # a phase is missing or out of date, or a blocking item this run could have checked was not


class PhaseState(StrEnum):
    CURRENT = "current"
    OUT_OF_DATE = "out_of_date"  # ran on code that has changed since (cache/snapshot.py)
    NOT_RUN = "not_run"


class PhaseStatus(Frozen):
    """What one other phase contributes to the verdict. Only a current phase's counts are used."""

    phase: Annotated[str, Field(pattern=r"^(scan|red_team|evaluate)$")]
    state: PhaseState
    run: str | None = None  # its run id or folder name, when there is one
    blockers: list[NonEmpty] = []  # open critical or high findings, red team proofs
    warnings: list[NonEmpty] = []  # medium findings, Evaluate failures


class ShipVerdict(Frozen):
    """Code's verdict (docs/decisions.md, 2026-11-20). `rule_blockers` cannot be dismissed; `agent_blockers` are the
    blocking concerns still standing (not dismissed). `repository_only`: no deployed URL was given, so the URL checks are
    listed in `not_checked` and do not stop a go."""

    verdict: Verdict
    repository_only: bool
    rule_blockers: list[NonEmpty] = []
    agent_blockers: list[NonEmpty] = []  # concern ids
    not_checked: list[NonEmpty] = []  # why the verdict is not ready, or the checks that needed an input not given
    warnings: list[NonEmpty] = []
    phases: list[PhaseStatus] = []
