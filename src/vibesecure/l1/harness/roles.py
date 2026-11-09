"""Role labels for the repo's own functions (D10): is this an identity check, an authorisation, a validator or a sanitiser?

The knowledge packs say what library functions do. They cannot say that `require_login` in this
repo checks a session, or that `clean_title` escapes HTML. The user's coding agent reads the function and
says, quoting the code that shows it (a pending item of kind `role`). Option A (decided 2026-10-28): the candidates are the functions
an entry point reaches that sit in one of three places, nothing more:

- a guard the framework runs before a handler, and the functions that guard calls directly;
- a function a handler calls directly;
- a function called on a traced flow path into a model call or a store access.

Option B, to replace this trigger once the phase 4 engines exist: ask only when a path query meets
a function nobody has labelled.

Everything the agent says is checked by code. The role must be one of the fixed list; the quote must
appear in the code it was shown, with comments and docstrings removed (they are the text a hostile
repository controls most easily); what the function does when it fails is taken from its own
control flow when that is clear (raises, returns false), and from the answer only otherwise. The
confidence is capped, and a label that fails a check is dropped and counted, never guessed. A
candidate nobody labelled (no answer yet, or an answer that failed the checks) is reported as unreviewed.

The labels become operations at the places the function is called (`auth_check`, `authorize`,
`validate`, `sanitise`), so the defences inventory, the identity facts and the tool facts need no
special case, and an attribute `role` on the function itself, which also covers a guard the
framework calls where the repo's own code never does.
"""

from dataclasses import dataclass, field
from pathlib import Path
from typing import Literal

from vibesecure.l1.answers import AGENT_CONFIDENCE_CAP
from vibesecure.l1.harness.agents import AgentContext
from vibesecure.l1.inventory import is_test_path
from vibesecure.l1.labels import Failure, Neutralises
from vibesecure.l1.operations import OperationGraph
from vibesecure.l1.resolve.callgraph import CodeGraph
from vibesecure.l1.resolve.controlflow import build_cfg, failure_summary, find_function
from vibesecure.l1.resolve.structure import Definition
from vibesecure.l1.slices import build_slice
from vibesecure.l1.untrusted import code_without_comments, normalise_for_match
from vibesecure.schema.evidence import Evidence, Frozen, ResolvedBy, SyntaxSpan
from vibesecure.schema.graph import Edge, EdgeType, Node, NodeType

MAX_FUNCTIONS = 40
MAX_FUNCTION_LINES = 80
CONFIDENCE_CAP = 0.7
Role = Literal["identity_check", "authorization", "validator", "sanitiser", "none"]
OPERATION_OF: dict[str, str] = {"identity_check": "auth_check", "authorization": "authorize", "validator": "validate", "sanitiser": "sanitise"}

@dataclass(frozen=True)
class RoleLabel:
    function: str
    role: str
    operation: str  # auth_check, authorize, validate or sanitise
    failure: str
    neutralises: tuple[str, ...]
    confidence: float
    quote: str
    model: str


@dataclass
class RoleResult:
    labels: dict[str, RoleLabel] = field(default_factory=dict)
    candidates: int = 0
    asked: int = 0
    rejected: int = 0  # answers dropped by the checks
    unreviewed: list[str] = field(default_factory=list)  # candidates nobody labelled
    skipped: int = 0  # candidates over the cap
    notes: list[str] = field(default_factory=list)

    def summary(self) -> str:
        if not self.candidates:
            return "no candidates"
        counts: dict[str, int] = {}
        for label in self.labels.values():
            counts[label.role] = counts.get(label.role, 0) + 1
        found = ", ".join(f"{n} {r.replace('_', ' ')}" for r, n in sorted(counts.items())) or "none labelled"
        return f"{self.candidates} candidate function(s): {found}; {len(self.unreviewed)} unreviewed" + (f", {self.rejected} answer(s) rejected by the checks" if self.rejected else "") + (f", {self.skipped} over the cap" if self.skipped else "")


def candidates(cg: CodeGraph, handlers: set[str], guard_edges: list[Edge], flow_edges: list[Edge]) -> list[Definition]:
    """Repo functions worth a model's time, in order of how directly they sit on a request's way in."""
    callees: dict[str, set[str]] = {}
    for c in cg.edges:
        if c.kind == "call":
            callees.setdefault(c.caller, set()).add(c.callee)
    guards = {e.target for e in guard_edges if e.type == EdgeType.GUARDED_BY}
    ranked: dict[str, int] = {}

    def add(function: str, rank: int) -> None:
        d = cg.definitions.get(function)
        if d is None or d.kind != "function" or is_test_path(d.file) or d.end_line - d.start_line + 1 > MAX_FUNCTION_LINES:
            return
        ranked[function] = min(rank, ranked.get(function, rank))

    for g in guards:
        add(g, 0)
        for callee in callees.get(g, ()):
            add(callee, 1)
    for h in handlers:
        for callee in callees.get(h, ()):
            add(callee, 2)
    for e in flow_edges:
        steps = e.attrs.get("path")
        for step in steps if isinstance(steps, list) else ():
            if isinstance(step, dict) and step.get("kind") == "call":
                end = step.get("end_byte")
                for called in cg.site_targets.get((str(step.get("file")), end if isinstance(end, int) else 0, False), ()):
                    add(called, 3)
    return [cg.definitions[f] for f in sorted(ranked, key=lambda f: (ranked[f], f))]


def _own_failure(cg: CodeGraph, d: Definition) -> str | None:
    """What the function's own control flow says it does when it fails, when that is clear."""
    pf = cg.parsed.get(d.file)
    fn = find_function(pf, d.start_byte, d.end_byte) if pf is not None else None
    cfg = build_cfg(pf, fn) if pf is not None and fn is not None else None
    behaviour = failure_summary(cfg).get("behaviour") if cfg is not None else None
    return behaviour if behaviour in ("raises", "returns_false") else None  # type: ignore[return-value]


def _apply_agent_roles(res: RoleResult, cg: CodeGraph, ctx: AgentContext, pending: list[Definition], labelled: set[str]) -> None:
    """Roles the user's coding agent gave. A role needs a quoted line found in the function's code
    with comments removed; one without is dropped and counted, the function stays unreviewed."""
    assert ctx.answers is not None
    for func in pending:
        answer = ctx.answers.role(func.id)
        if answer is None:
            continue
        sl = build_slice(Path(ctx.root), func.file, func.start_line, func.end_line, ctx.redact, context=0)
        if sl is None:
            continue
        if answer.role == "none":
            labelled.add(func.id)
            continue
        quote = answer.evidence_quote
        if len(quote) < 4 or normalise_for_match(quote) not in normalise_for_match(code_without_comments(sl.text)):
            res.rejected += 1
            continue
        labelled.add(func.id)
        res.labels[func.id] = RoleLabel(
            function=func.id, role=answer.role, operation=OPERATION_OF[answer.role], failure=_own_failure(cg, func) or answer.failure,
            neutralises=tuple(answer.neutralises) if answer.role == "sanitiser" else (),
            confidence=max(0.0, min(AGENT_CONFIDENCE_CAP, answer.confidence)), quote=" ".join(quote.split())[:160], model="agent" if answer.by == "agent" else "model",
        )  # fmt: skip


def label_roles(cg: CodeGraph, ctx: AgentContext, ordered: list[Definition]) -> RoleResult:
    res = RoleResult(candidates=len(ordered))
    pending = ordered[:MAX_FUNCTIONS]
    res.skipped = max(0, len(ordered) - MAX_FUNCTIONS)
    labelled: set[str] = set()
    if ctx.answers is not None and len(ctx.answers):
        _apply_agent_roles(res, cg, ctx, pending, labelled)
        pending = [d for d in pending if d.id not in labelled]
    res.unreviewed = [d.id for d in pending]  # nobody has answered for them yet: they go to the coding agent as `role` items
    return res


def add_role_operations(operations: OperationGraph, cg: CodeGraph, labels: dict[str, RoleLabel]) -> tuple[list[Node], list[Edge]]:
    """An operation node at every call to a labelled function, so the later stages treat it like a library call."""
    nodes: list[Node] = []
    edges: list[Edge] = []
    taken = {n.id for n in operations.nodes}
    for call in sorted(cg.edges, key=lambda e: (e.caller, e.start_byte, e.callee)):
        label = labels.get(call.callee)
        if label is None or call.kind != "call" or call.caller == call.callee:
            continue
        base = f"{call.caller}#{label.operation}:{call.callee.split('::', 1)[-1]}"
        node_id, n = base, 1
        while node_id in taken:
            n += 1
            node_id = f"{base}#{n}"
        taken.add(node_id)
        ev = Evidence(file=call.file, start_line=call.start_line, end_line=max(call.start_line, call.end_line),
                      span=SyntaxSpan(node_type="call", start_byte=call.start_byte, end_byte=call.end_byte), extraction_method="call to a function labelled by role")  # fmt: skip
        attrs: dict[str, object] = {
            "operation": label.operation, "symbol": call.callee, "package": "repo", "derived": False, "via": "call", "returns_external_data": False,
            "data_arguments": [], "label_confidence": label.confidence, "labelled_by": label.model, "failure": label.failure,
            "repo_function": call.callee, "role": label.role, "role_quote": label.quote,
        }  # fmt: skip
        if label.neutralises:
            attrs["neutralises"] = list(label.neutralises)
        nodes.append(Node(id=node_id, type=NodeType.OPERATION, name=call.callee.split("::", 1)[-1], evidence=ev, confidence=label.confidence, resolved_by=ResolvedBy.MODEL, attrs=attrs))  # type: ignore[arg-type]
        edges.append(Edge(source=call.caller, target=node_id, type=EdgeType.INVOKES, evidence=ev, confidence=label.confidence, resolved_by=ResolvedBy.MODEL, attrs={"operation": label.operation}))
        edges.append(Edge(source=node_id, target=call.callee, type=EdgeType.INVOKES, evidence=ev, confidence=label.confidence, resolved_by=ResolvedBy.MODEL))
    return nodes, edges


def role_attrs(label: RoleLabel) -> dict[str, object]:
    return {"role": {"role": label.role, "operation": label.operation, "failure": label.failure, "neutralises": list(label.neutralises),
                     "confidence": label.confidence, "labelled_by": label.model, "quote": label.quote}}  # fmt: skip
