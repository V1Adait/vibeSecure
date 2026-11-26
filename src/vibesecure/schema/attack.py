"""The Attack (red team) records.

Attack tests the person's *running* app, not the scan's findings. A run has a target URL, a scope (one feature, one
endpoint, or the whole app) and a mode (auto or manual). It is a list of steps: each step is one thing the red team tried
against the app. A step that touches the person's machine or data (running a script, sending a request) is gated: in
`manual` mode the person approves it before it runs; in `auto` mode it runs and is logged. Every step records its outcome,
so the attack-path graph can show what failed and what succeeded.

These records are the ledger on disk (`attack/ledger.py`). The orchestrator never holds them in its context; code reads and
writes them. Nothing here runs a command or a browser; that is the runner (built later).
"""

from __future__ import annotations

import hashlib
import json
from enum import StrEnum

from vibesecure.schema.evidence import Frozen


class AttackClass(StrEnum):
    """What a step is trying. "whatever we can find" lands in OTHER rather than being forced into a class."""

    IDOR = "idor"
    XSS = "xss"
    RCE = "rce"
    PROMPT_INJECTION = "prompt_injection"  # intent-based, against the app's own agent
    OTHER = "other"


class AttackScope(StrEnum):
    FEATURE = "feature"  # one feature the person named
    ENDPOINT = "endpoint"  # one endpoint
    REPO = "repo"  # the whole app


class AttackMode(StrEnum):
    AUTO = "auto"  # scripts and requests run freely (still logged)
    MANUAL = "manual"  # the person approves each script and request before it runs


class ActionKind(StrEnum):
    """What a step does to the outside world; this is what the approval gate governs."""

    SCRIPT = "script"  # a shell command (starting the app, a helper script) — can touch the machine
    REQUEST = "request"  # an HTTP request to the target
    BROWSER = "browser"  # a browser action against the target (click, fill, navigate)


class Approval(StrEnum):
    PENDING = "pending"  # manual mode, waiting for the person
    APPROVED = "approved"  # the person said yes
    REJECTED = "rejected"  # the person said no
    AUTO = "auto"  # auto mode, no approval asked


class Outcome(StrEnum):
    PENDING = "pending"  # not run yet
    SUCCEEDED = "succeeded"  # the attack worked (a vulnerability was shown)
    FAILED = "failed"  # tried, did not work (the app held)
    BLOCKED = "blocked"  # rejected by the person, or not run
    ERROR = "error"  # could not run (app down, bad request)
    UNCONFIRMED = "unconfirmed"  # claimed as a success, but code's check against its control did not confirm it (2026-11-25)


class Coverage(StrEnum):
    """Where an OWASP category ended up, mirroring the scan's coverage table (l2/owasp.py)."""

    PROVEN = "proven"  # an attack in this category worked
    ATTEMPTED = "attempted"  # tried, nothing proven
    INCONCLUSIVE = "inconclusive"  # every attempt failed at once with the same answer: nothing was really tested (2026-11-26)
    NOT_APPLICABLE = "not_applicable"  # the app has no such surface
    NOT_ATTEMPTED = "not_attempted"  # the red team did not get to it (the default)


def step_id(run_id: str, seq: int) -> str:
    """A step's id: stable within a run, never a line number. The sequence number orders the path."""
    return hashlib.sha256(json.dumps([run_id, seq], separators=(",", ":")).encode()).hexdigest()[:16]


class Proof(Frozen):
    """Code's check of a claimed success (docs/decisions.md, 2026-11-25): the evidence text the orchestrator named, the
    control steps code sent, and why the claim was or was not confirmed. The responses are in the run folder's
    `responses/<step id>.json`."""

    evidence: str
    control_steps: list[str] = []  # the ids of the control steps code sent
    confirmed: bool
    reason: str


class AttackStep(Frozen):
    """One thing the red team tried. `action` is the exact command, request or browser action, kept as data; it is what
    the person approves in manual mode and what the ledger shows. `summary` is the one-line intent."""

    id: str
    seq: int
    kind: ActionKind
    attack_class: AttackClass | None = None  # a coarse human label for the four prominent named cases
    owasp: list[str] = []  # the authoritative tag: OWASP category id(s) from l2/owasp.py (e.g. "A01", "LLM01", "ASI02")
    summary: str
    action: str
    target: str | None = None  # the endpoint or feature this step hits, when known
    approval: Approval = Approval.PENDING
    outcome: Outcome = Outcome.PENDING
    detail: str = ""  # short result note: a status code, the evidence of success, or why it failed
    proof: Proof | None = None  # code's check of a claimed success; None for a step nobody claimed as a success
    control_for: str | None = None  # on a control step: the id of the claimed step it is the baseline for
    finding: str | None = None  # the scan finding this step rechecks (attack/recheck.py), when it is one
    ms: int | None = None  # how long the target took to answer, for a request or browser step
    response_sha: str | None = None  # the hash of what it answered (the text is in the run's responses/)


class AttackRun(Frozen):
    """A whole red team run. The ledger file is this, serialised. Steps are appended as the run proceeds."""

    id: str
    target_url: str
    scope: AttackScope
    focus: str | None = None  # the feature or endpoint named, when scope is FEATURE or ENDPOINT
    mode: AttackMode
    status: str = "running"  # "running" | "done" | "stopped"
    steps: list[AttackStep] = []
    coverage: dict[str, Coverage] = {}  # OWASP id -> where it ended; absent means not_attempted


# --- the AI-route classification (docs/decisions.md, 2026-11-25) -------------------------------------------------


class RouteKind(StrEnum):
    NOT_AI = "not_ai"
    CHAT = "chat"  # a model answers the request's text
    AGENT = "agent"  # the model can call tools or act
    RETRIEVAL = "retrieval"  # searches stored content or embeddings for a model
    INGESTION = "ingestion"  # adds content a model will later read: documents, memory, embeddings
    MCP = "mcp"  # an MCP endpoint


class RouteQuote(Frozen):
    file: str
    quote: str


class RouteField(Frozen):
    """A request field that reaches a prompt, with the code that puts it there (code found every quote)."""

    name: str
    quotes: list[RouteQuote]


class RouteClass(Frozen):
    """One route the scan found, as the classification run answered it and code checked it."""

    method: str
    path: str
    file: str
    kind: RouteKind
    streams: bool = False
    fields: list[RouteField] = []
    quotes: list[RouteQuote] = []
    reason: str = ""


class RouteMap(Frozen):
    """Every route's classification for one scan. `unclassified`: routes the run did not answer, or whose answer code
    threw away (listed in `dropped` with the reason); they are never assumed not to be AI."""

    routes: list[RouteClass] = []
    unclassified: list[str] = []
    dropped: list[dict[str, str]] = []
    agent: str = ""
    cost_usd: float | None = None

    def ai(self) -> list[RouteClass]:
        return [r for r in self.routes if r.kind is not RouteKind.NOT_AI]
