"""Posture's records: the control catalogue, each control's state with the evidence behind it, and the score.

Posture is Improve's second screen (docs/decisions.md, 2026-11-25): a scorecard of 40 fixed controls, each protected,
unprotected, not applicable or unknown, decided by code from the evidence the other phases left (Ship's items, the review's
OWASP coverage and findings, the scan's findings, the red team's coverage, Evaluate's runs), and one score. The catalogue
itself is data in `vibesecure.improve.controls`. Nothing here runs anything.
"""

from __future__ import annotations

from enum import StrEnum
from typing import Annotated

from pydantic import Field, model_validator

from vibesecure.l2.owasp import ALL as OWASP_IDS
from vibesecure.schema.evidence import Frozen
from vibesecure.schema.ship import PhaseState, Quote

NonEmpty = Annotated[str, Field(min_length=1)]
ControlId = Annotated[str, Field(pattern=r"^C[0-9]{2}$")]
_CWE = r"^CWE-[0-9]+$"


class Group(StrEnum):
    ACCESS = "access"  # access and identity
    SECRETS = "secrets"
    TRANSPORT = "transport"  # transport and production config
    INJECTION = "injection"  # injection and output
    AI = "ai"  # AI inputs and limits
    AGENCY = "agency"
    RELIABILITY = "reliability"
    SUPPLY_CHAIN = "supply_chain"  # supply chain and pipeline


class Links(Frozen):
    """Where a control's evidence comes from. A review finding counts for the control when its OWASP ids meet `review`
    and, if `cwe` is given, its CWEs meet `cwe` too (so one SQL-injection finding under A05 does not mark the XSS control
    unprotected). A scan finding counts when its CWEs meet `cwe` or its check id starts with one of `checks`."""

    ship: list[Annotated[str, Field(pattern=r"^[WAI][0-9]{1,2}$")]] = []
    review: list[NonEmpty] = []  # OWASP ids: the category's status and its findings
    red_team: list[NonEmpty] = []  # OWASP ids: the red team's coverage
    cwe: list[Annotated[str, Field(pattern=_CWE)]] = []
    checks: list[NonEmpty] = []  # scan check-id prefixes, e.g. "gitleaks."
    evaluate: bool = False  # Evaluate's latest run
    promise: bool = False  # the review's findings where code does not enforce a rule the project states

    @model_validator(mode="after")
    def _known(self) -> Links:
        unknown = [o for o in [*self.review, *self.red_team] if o not in OWASP_IDS]
        if unknown:
            raise ValueError(f"unknown OWASP ids: {unknown}")
        if not (self.ship or self.review or self.red_team or self.cwe or self.checks or self.evaluate or self.promise):
            raise ValueError("a control needs at least one source of evidence")
        return self


class Control(Frozen):
    """One fixed control. `id` is stable (history compares runs by it): never renumbered, only added. `blocks`: whether an
    unprotected control goes in the roadmap's first tier (Ship blocks on it) or the second (Ship warns)."""

    id: ControlId
    group: Group
    title: NonEmpty  # the control, as a statement of what the app does
    blocks: bool
    links: Links


class ControlState(StrEnum):
    PROTECTED = "protected"
    UNPROTECTED = "unprotected"
    NOT_APPLICABLE = "not_applicable"  # the app has nothing the control is about, by the evidence's own answers
    UNKNOWN = "unknown"  # no evidence settled it


class Source(StrEnum):
    SHIP = "ship"
    REVIEW = "review"
    SCAN = "scan"
    RED_TEAM = "red_team"
    EVALUATE = "evaluate"


class Effect(StrEnum):
    AGAINST = "against"  # failed, found or proven: the control is missing
    FOR = "for"  # passed, checked, attacked and held
    NOT_APPLICABLE = "not_applicable"


class EvidenceItem(Frozen):
    """One piece of evidence for one control. `ref` names it in its source: a checklist item id, an OWASP id or a
    finding id. Quotes are the ones the source already checked; Posture copies them, never makes new ones."""

    source: Source
    ref: NonEmpty
    effect: Effect
    text: NonEmpty
    quotes: list[Quote] = []
    file: str | None = None  # a finding's file, when the evidence is a finding


class ControlResult(Frozen):
    control: ControlId
    state: ControlState
    evidence: list[EvidenceItem] = []


class SourceStatus(Frozen):
    """What one phase contributed. Only a current phase's evidence is used; an out-of-date one's controls stay unknown."""

    source: Source
    state: PhaseState
    run: str | None = None


class Score(Frozen):
    """protected / (protected + unprotected + unknown), as a whole percent; not applicable is left out (2026-11-25).
    None when every control is not applicable."""

    percent: Annotated[int, Field(ge=0, le=100)] | None
    protected: Annotated[int, Field(ge=0)]
    unprotected: Annotated[int, Field(ge=0)]
    unknown: Annotated[int, Field(ge=0)]
    not_applicable: Annotated[int, Field(ge=0)]


class Scorecard(Frozen):
    controls: list[ControlResult]
    score: Score
    sources: list[SourceStatus]


class RoadmapStep(Frozen):
    """One step of the roadmap (2026-11-25): the controls one change adds (several only when the agent merged them on a
    shared quoted location), its tier (1: unprotected and Ship blocks on it; 2: unprotected and Ship warns; 3: unknown),
    the agent's why-this-first note with its quotes when it gave one that code checked, and for tier 3 what would settle
    it. `fix_prompt` is built by code from the step's evidence."""

    controls: Annotated[list[ControlId], Field(min_length=1)]
    tier: Annotated[int, Field(ge=1, le=3)]
    note: str | None = None
    quotes: list[Quote] = []
    settle_by: list[NonEmpty] = []
    fix_prompt: str = ""


class AIKind(StrEnum):
    MODEL = "model"  # a model the app calls, by its id
    LIBRARY = "library"  # an SDK or framework the app's AI code imports
    MCP_SERVER = "mcp_server"
    TOOL = "tool"  # a function the model can call
    AGENT = "agent"  # a loop that lets the model act on its own
    VECTOR_STORE = "vector_store"
    PROVIDER = "provider"  # a hosted AI service the app sends data to


class AIComponent(Frozen):
    """One entry of the AI-BOM (2026-11-25). `by`: code found it, or the agent added it with quotes code found. Code's
    entries are never removed or changed by the agent; it may only add where-used quotes to them (`used_in`)."""

    kind: AIKind
    name: NonEmpty
    by: Annotated[str, Field(pattern=r"^(code|agent)$")]
    provider: str | None = None
    version: str | None = None
    purpose: str = ""
    files: list[NonEmpty] = []  # where code found it
    used_in: list[Quote] = []
    pinned: bool | None = None  # MCP servers: whether the command or URL names a fixed version
    detail: str = ""  # MCP servers: the command or URL, never an env value


class AIBOM(Frozen):
    components: list[AIComponent]
    libraries: list[NonEmpty] = []  # every package the app imports (ecosystem:name), for the person to see the whole list
    dropped: list[dict[str, str]] = []


class RunbookKey(Frozen):
    """A key to rotate in an incident. Only its name and where it is read are kept, never its value. `source`: a Gitleaks
    finding (a key that was committed; `in_history` when only git history holds it) or a secret-looking env variable name
    the code reads. `service` and the extra `used_in` quotes may come from the agent, checked by code."""

    name: NonEmpty
    source: Annotated[str, Field(pattern=r"^(gitleaks|env)$")]
    file: str | None = None
    in_history: bool = False
    rotate_at: str | None = None
    service: str = ""
    used_in: list[Quote] = []


class RunbookSwitch(Frozen):
    """How to switch one AI feature off quickly. `exists` is False when the agent found no switch and quoted the code
    that would need one."""

    feature: NonEmpty
    how: NonEmpty
    exists: bool
    by: Annotated[str, Field(pattern=r"^(code|agent)$")]
    quotes: list[Quote] = []


class Runbook(Frozen):
    keys: list[RunbookKey] = []
    switches: list[RunbookSwitch] = []
    kill_switch: dict[str, str] | None = None  # Ship's A11 answer: its state and reason, when Ship answered it
    dropped: list[dict[str, str]] = []


class EntryPoint(Frozen):
    """A route the map scan found: where outside input reaches the app."""

    method: str
    path: NonEmpty
    file: NonEmpty
    line: int = 1
    kind: str | None = None  # the AI-route classification's kind (2026-11-25), when it has run
    fields: list[str] = []  # the request fields that reach a prompt


class Sink(Frozen):
    """A site of a dangerous operation the review's inventory listed (l2/sinks.py), by class."""

    cls: NonEmpty
    file: NonEmpty
    line: int
    code: str = ""


class FlowStep(Frozen):
    file: NonEmpty
    line: int
    quote: str = ""
    note: str = ""


class Flow(Frozen):
    """A review finding's path from an untrusted input to where it does harm, every step checked by the review's code."""

    finding: NonEmpty  # its stable id
    title: NonEmpty
    severity: NonEmpty
    owasp: list[str] = []
    steps: list[FlowStep] = []


class Boundary(Frozen):
    """A trust boundary the agent named (e.g. browser to server, server to model provider, model to tools), with quotes
    code found."""

    name: NonEmpty
    between: NonEmpty
    quotes: list[Quote]


class UntrustedInput(Frozen):
    """An input the app must not trust (a request body, an uploaded file, a retrieved document, a tool's result), named by
    the agent with quotes code found."""

    name: NonEmpty
    reaches: str = ""
    quotes: list[Quote]
    by: Annotated[str, Field(pattern=r"^(code|agent)$")] = "agent"  # code: an ingestion route from the classification


class ThreatModel(Frozen):
    entry_points: list[EntryPoint] = []
    sinks: list[Sink] = []
    sink_classes: dict[str, str] = {}  # class -> what a reviewer looks for
    flows: list[Flow] = []
    boundaries: list[Boundary] = []
    inputs: list[UntrustedInput] = []
    review_ran: bool = False
    dropped: list[dict[str, str]] = []


class Roadmap(Frozen):
    steps: list[RoadmapStep]
    ordered_by: Annotated[str, Field(pattern=r"^(agent|code)$")]  # code when the agent did not run or its answer failed
    dropped: list[dict[str, str]] = []  # parts of the agent's answer code threw away, with the reason
