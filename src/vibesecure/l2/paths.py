"""Every way in -> dangerous operation path, accounted for (coverage decision 1, decided 2026-11-09, option A).

Width is where most missed findings are lost: the path from an input to a dangerous call was never looked at. So every
path gets exactly one state, stored on the graph and counted in the report, and nothing is left out silently:

  reviewed     the user's coding agent answered an item about this path's operation, and the answer passed the checks
  ruled_out    code proves it harmless: a sanitiser on the path neutralises this operation's danger (with its id)
  blocked      the path could not be followed all the way: the trace was cut, or the function holding the operation may
               be called through a call nobody could follow (that call is named, for a `resolve_call` item)
  unreviewed   not yet looked at (the default)

A path is a `passes_untrusted_to` flow edge from a source (a way in) to a dangerous operation. A dangerous operation no
flow reaches has no known way in; it is listed too, under the same states, with lower priority, never as safe.

Each path also records what stands between the input and the operation (its properties). Code fills what it can prove
from the graph; what it cannot prove is `not_checked` (a later item asks the agent), and "none found" is said as such:

  input_filtering  the validators and sanitisers on the path, and whether one neutralises this operation's danger
  identity         for a request: what the route checks found (none, not on every path, or no problem found)
  approval         for a tool's input: an approval gate on the tool, or none found
  isolation        for code execution and shell: a sandbox call in the same function, or none found
  prompt_rules     the rules prompts given to the model state about this operation, and whether code enforces them
                   (l2/prompt_rules.py), or not_checked until those prompts are read
  authorisation, limits  not_checked here (filled by items in later steps)

Severity comes from the taint playbook's sinks (`untrusted-input-to-dangerous-call`), one step lower for fetched
content, as the taint check does. An operation that playbook does not rate is `unrated`, and counted as open like high
and critical: an unrated path is never read as minor.
"""

import hashlib
import re
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING

from pydantic import JsonValue

from vibesecure.graph.store import GraphStore
from vibesecure.l1.pending import PendingItem
from vibesecure.l1.gaps import TRACE_CUT, UNKNOWN_ENTRY, UNRESOLVED_CALL, Gap, is_dynamic
from vibesecure.l2.catalogue_loader import load_catalogue
from vibesecure.l1.slices import RedactMap
from vibesecure.l2.pass_through import _Graph
from vibesecure.l2.path_review import Gate, is_test_file, review_paths
from vibesecure.l2.taint import _down, _strs, cleaner_index, cleaners_on, neutralised_by
from vibesecure.schema.finding import Severity
from vibesecure.schema.graph import Edge, EdgeType, Node, NodeType

# The dangerous operations of the coverage design: code execution, shell, files, outbound requests, SQL and database
# writes, deserialisation, model calls, tool and MCP calls, memory writes, queues.
DANGEROUS = frozenset({
    "code_exec", "shell", "deserialize", "file_read", "file_write", "http_request", "db_read", "db_write",
    "vector_write", "queue", "llm_call", "agent_run", "mcp_client",
})  # fmt: skip
STATES = ("reviewed", "ruled_out", "blocked", "unreviewed")
SEVERITIES = ("critical", "high", "medium", "low", "info", "unrated")
OPEN_SEVERITIES = frozenset({"critical", "high", "unrated"})  # left open, these keep a scan from saying NO ISSUES FOUND
REVIEWED = frozenset({"confirmed", "mitigated"})  # an agent's answer that passed the checks
IDENTITY_CHECKS = {"route-without-auth": "none_found", "auth-after-risky-work": "not_on_every_path"}
TAINT_CHECK = "untrusted-input-to-dangerous-call"
MAX_BLOCKS = 8  # blocks of code a path item shows
MAX_BLOCK_LINES = 40
CONTEXT = 2
MAX_UP = 6  # how far up the callers a no-way-in operation is followed to find who could call it
MAX_GATES = 6  # gate blocks a path item shows
GATE_DEPTH = 2  # how deep below a function called before the operation code still counts as running before it
# Operations that can stand between an input and the operation: identity and permission checks, validators,
# sanitisers, approvals, rate limits, sandboxes.
GATE_OPS = frozenset({"auth_check", "authorize", "validate", "sanitise", "approval", "rate_limit", "sandbox"})
FUNCTION_TYPES = (NodeType.FUNCTION, NodeType.HANDLER)
_CALLEE = re.compile(r"call through (.+?) not resolved \(")  # the unresolved-call gap's own fixed wording (l1/gaps.py)


@dataclass
class PathRecord:
    id: str  # stable: a hash of the way in and the operation's node ids
    operation_node: str
    operation: str
    source: str  # the way in's node id; "" for an operation with no known way in
    kind: str  # the way in's kind (request, tool_input, model_output...), or "no_known_way_in"
    trust: str
    severity: str
    state: str
    reason: str
    file: str
    line: int
    properties: dict[str, JsonValue] = field(default_factory=dict)
    blocked_by: str = ""  # the call that could not be followed, for a resolve_call item
    spans: tuple[tuple[str, int, int], ...] = ()  # the code a review item shows: (file, first line, last line) per block
    # Defences outside the path's own steps that code confirmed run before the operation (route guards, a check or a
    # checking function called earlier on the path, a decorator, the tool's approval gate), shown as `gate` blocks;
    # `before` every function code confirmed runs before the operation, which a requested function must be among to
    # count as a gate; `frames` the functions the path runs through, named in the item so a minion can ask by id.
    gates: tuple[tuple[str, int, int, str, str], ...] = ()
    before: frozenset[str] = frozenset()
    frames: tuple[str, ...] = ()
    # After a review (l2/path_review.py): vulnerable / awaiting_refutation / confirmed / suppressed / not_vulnerable / unclear,
    # with the claim (mechanism and step quotes) and the quote that settled it.
    outcome: str = ""
    claim: dict[str, JsonValue] = field(default_factory=dict)
    quote: str = ""

    def as_json(self) -> dict[str, JsonValue]:
        return {
            "id": self.id, "operation_node": self.operation_node, "operation": self.operation, "source": self.source, "kind": self.kind,
            "trust": self.trust, "severity": self.severity, "state": self.state, "reason": self.reason, "file": self.file, "line": self.line,
            "properties": self.properties, "blocked_by": self.blocked_by, "outcome": self.outcome, "claim": self.claim, "quote": self.quote,
            "gates": [{"where": f"{f}:{a}-{b}", "kind": k, "why": w} for f, a, b, k, w in self.gates], "frames": [*self.frames],
        }  # fmt: skip


@dataclass
class PathLedger:
    paths: list[PathRecord] = field(default_factory=list)
    pending: list[PendingItem] = field(default_factory=list)  # a `resolve_call` item per call that blocks a path (D3, option A)

    def counts(self) -> dict[str, dict[str, int]]:
        """severity -> state -> count, every severity and state present."""
        c = Counter((p.severity, p.state) for p in self.paths)
        return {sev: {st: c[(sev, st)] for st in STATES} for sev in SEVERITIES if any(c[(sev, st)] for st in STATES)}

    @property
    def open(self) -> list[PathRecord]:
        """High, critical and unrated paths nobody has reviewed or ruled out, or whose claim still waits for its refutation."""
        return [p for p in self.paths if p.severity in OPEN_SEVERITIES and (p.state in ("unreviewed", "blocked") or p.outcome == "awaiting_refutation")]

    @property
    def confirmed(self) -> list[PathRecord]:
        return [p for p in self.paths if p.outcome == "confirmed"]

    def summary(self) -> str:
        flows = sum(1 for p in self.paths if p.source)
        by_state = Counter(p.state for p in self.paths)
        text = f"{flows} way-in -> operation path(s) and {len(self.paths) - flows} operation(s) with no known way in: "
        text += ", ".join(f"{by_state[s]} {s.replace('_', ' ')}" for s in STATES)
        if self.open:
            text += f"; {len(self.open)} high, critical or unrated still open"
        return text


def path_id(source: str, operation_node: str) -> str:
    return "path:" + hashlib.sha256(f"{source}->{operation_node}".encode()).hexdigest()[:16]


def _taint_sinks(checks_dir: Path | None) -> dict[str, dict[str, JsonValue]]:
    for spec in load_catalogue(checks_dir):
        if spec.id == TAINT_CHECK:
            raw = spec.params.get("sinks")
            return {k: v for k, v in raw.items() if isinstance(v, dict)} if isinstance(raw, dict) else {}
    return {}


def _short(name: str) -> str:
    """The name a call would use: `self.handlers[k].run(` -> `run`; `module::Class.method` -> `method`."""
    tail = name.rsplit("::", 1)[-1].split("(", 1)[0]
    return tail.rsplit(".", 1)[-1].strip()


def account_paths(
    store: GraphStore, root: Path, gaps: list[Gap], verdicts: dict[str, list[tuple[str, str]]], checks_dir: Path | None = None,
    answers: "AnswerStore | None" = None, redact: RedactMap | None = None, rules: "RuleLedger | None" = None,
) -> PathLedger:
    """Build the path ledger, apply the coding agent's path reviews and refutations (l2/path_review.py), and store each
    record on the graph: as `coverage` on the flow edge, or on the operation's node when no flow reaches it."""
    g = _Graph(store, root)
    sinks = _taint_sinks(checks_dir)
    cleaners = cleaner_index(g)
    owner = {op.id: fn for fn, ops in g.ops.items() for op, _ in ops}
    cut = {gp.subject for gp in gaps if gp.kind == TRACE_CUT}
    uncalled = {sink: gp.subject for gp in gaps if gp.kind == UNKNOWN_ENTRY for sink in gp.detail.split(",") if sink}
    # Calls nobody could follow, by the name they call: one may be how an uncalled function is reached.
    unresolved: dict[str, tuple[Gap, str]] = {}  # called name -> (the gap, the call's text as the resolver keys it)
    for gp in gaps:
        if gp.kind == UNRESOLVED_CALL and is_dynamic(gp.detail) and (m := _CALLEE.search(gp)):
            unresolved.setdefault(_short(m.group(1)), (gp, m.group(1)))
    callers: dict[str, set[str]] = defaultdict(set)
    for fn, edges in g.calls.items():
        for e in edges:
            callers[e.target].add(fn)
    endpoints_of: dict[str, list[str]] = defaultdict(list)
    for endpoint, handler in g.handler_of.items():
        endpoints_of[handler].append(endpoint)
    approvals: dict[str, list[str]] = defaultdict(list)  # tool node -> approval gates
    for e in store.edges(EdgeType.APPROVES):
        approvals[e.target].append(e.source)
    for e in store.edges(EdgeType.GUARDED_BY):
        target = g.nodes.get(e.target)
        if target is not None and target.type == NodeType.APPROVAL_GATE:
            approvals[e.source].append(e.target)
    tool_of: dict[str, str] = {}  # a tool's input source -> its tool node
    flows = list(store.edges(EdgeType.PASSES_UNTRUSTED_TO))
    for e in flows:
        if e.attrs.get("role") == "input" and (src := g.nodes.get(e.source)) is not None and src.type == NodeType.TOOL:
            tool_of[e.target] = e.source

    def reviewed(subject: str) -> str:
        done = [check for check, verdict in verdicts.get(subject, []) if verdict in REVIEWED]
        return f"answered for the {done[0]} check" if done else ""

    def severity(op: str, trust: str) -> str:
        rated = sinks.get(op, {}).get("severity")
        if not isinstance(rated, str) or rated not in {s.value for s in Severity}:
            return "unrated"
        return _down(Severity(rated)).value if trust == "external" else rated

    def isolation(op: Node) -> JsonValue:
        if op.attrs.get("operation") not in ("code_exec", "shell"):
            return {"status": "not_applicable"}
        boxes = [o.id for o, _ in g.ops.get(owner.get(op.id, ""), ()) if o.attrs.get("operation") == "sandbox"]
        return {"status": "sandbox_in_function", "by": [*boxes[:5]]} if boxes else {"status": "none_found"}

    def identity(source: Node | None) -> JsonValue:
        if source is None or source.attrs.get("kind") != "request":
            return {"status": "not_applicable"}
        handler = source.id.split("#source", 1)[0]
        routes = [str(source.attrs["route"])] if isinstance(source.attrs.get("route"), str) else endpoints_of.get(handler, [])
        if not routes:
            return {"status": "not_checked", "why": "no route found for this handler"}
        found = sorted({IDENTITY_CHECKS[c] for r in routes for c, _ in verdicts.get(r, []) if c in IDENTITY_CHECKS})
        if found:
            return {"status": found[0] if len(found) == 1 else "none_found", "routes": [*routes[:5]]}
        return {"status": "no_problem_found_by_checks", "routes": [*routes[:5]]}

    def approval(source: Node | None) -> JsonValue:
        tool = tool_of.get(source.id) if source is not None else None
        if tool is None:
            return {"status": "not_applicable"}
        gates = sorted(set(approvals.get(tool, [])))
        return {"status": "approval_gate", "by": [*gates[:5]]} if gates else {"status": "none_found"}

    def filtering(steps: object, op: str) -> tuple[JsonValue, bool]:
        found = cleaners_on(steps, cleaners)
        dangers = set(_strs(sinks.get(op, {}).get("dangers")))
        neutral = neutralised_by(found)
        if dangers and neutral & dangers:
            status = "neutralised"
        elif any(c.attrs.get("operation") == "sanitise" for c in found):
            status = "wrong_cleaner"  # a sanitiser for another danger counts as unfiltered
        elif found:
            status = "validated_only"
        else:
            status = "none_found"
        return {"status": status, "cleaners": [*sorted({c.id for c in found})[:5]], "neutralises": [*sorted(neutral)], "danger": [*sorted(dangers)]}, status == "neutralised"

    def blocker(op_id: str) -> tuple[Gap, str] | None:
        """An unfollowed call that may lead to the function holding this operation: one whose called name is the name of
        that function or of a function above it with no callers of its own."""
        seen, frontier = set(), [owner.get(op_id, "")]
        for _ in range(MAX_UP):
            nxt: list[str] = []
            for fn in frontier:
                if not fn or fn in seen:
                    continue
                seen.add(fn)
                if not callers.get(fn) and (hit := unresolved.get(_short(fn))) is not None:
                    return hit
                nxt += sorted(callers.get(fn, ()))
            frontier = nxt
        return None

    def flow_spans(steps: object) -> tuple[tuple[str, int, int], ...]:
        """One block per run of steps in the same function, a few lines around them."""
        blocks: list[tuple[str, str, int, int]] = []  # (file, scope, first line, last line)
        for st in steps if isinstance(steps, list) else []:
            if not isinstance(st, dict) or not isinstance(st.get("line"), int):
                continue
            file, scope, line = str(st.get("file")), str(st.get("scope")), int(st["line"])
            if blocks and blocks[-1][:2] == (file, scope):
                f, sc, a, b = blocks[-1]
                blocks[-1] = (f, sc, min(a, line), max(b, line))
            else:
                blocks.append((file, scope, line, line))
        out = [(f, max(1, a - CONTEXT), min(b + CONTEXT, a + MAX_BLOCK_LINES)) for f, _, a, b in blocks]
        return tuple(dict.fromkeys(out))[:MAX_BLOCKS]

    def op_spans(op: Node) -> tuple[tuple[str, int, int], ...]:
        fn = g.nodes.get(owner.get(op.id, ""))
        line = op.evidence.start_line
        if fn is None:
            return ((op.evidence.file, max(1, line - CONTEXT), line + CONTEXT),)
        first, last = fn.evidence.start_line, min(fn.evidence.end_line, fn.evidence.start_line + MAX_BLOCK_LINES)
        out = [(fn.evidence.file, first, last)]
        if not first <= line <= last:
            out.append((op.evidence.file, max(1, line - CONTEXT), line + CONTEXT))
        return tuple(out)

    by_short: dict[str, list[str]] = defaultdict(list)  # a function's own name -> its ids, to read a decorator's name
    for n in g.nodes.values():
        if n.type in FUNCTION_TYPES:
            by_short[_short(n.id)].append(n.id)
    lines_of: dict[str, list[str]] = {}

    def decorators(fn: Node) -> list[str]:
        """The repo functions decorating `fn`, where the decorator's name names exactly one function."""
        rel = fn.evidence.file
        if rel not in lines_of:
            try:
                lines_of[rel] = (root / rel).read_text(encoding="utf-8", errors="replace").splitlines()
            except OSError:
                lines_of[rel] = []
        lines, out = lines_of[rel], []
        i = fn.evidence.start_line - 1  # the evidence may start at the first decorator or at the definition
        while 0 <= i < len(lines) and lines[i].strip().startswith("@"):
            i += 1
        i -= 1
        while i >= 0 and lines[i].strip().startswith("@"):
            name = lines[i].strip()[1:].split("(", 1)[0].strip()
            hits = by_short.get(name.rsplit(".", 1)[-1], [])
            if len(hits) == 1 and hits[0] != fn.id:
                out.append(hits[0])
            i -= 1
        return out

    def checks_in(fn_id: str) -> bool:
        node = g.nodes.get(fn_id)
        role = node.attrs.get("role") if node is not None else None
        return (isinstance(role, dict) and role.get("operation") in GATE_OPS) or any(o.attrs.get("operation") in GATE_OPS for o, _ in g.ops.get(fn_id, ()))

    def frames_of(steps: object, op: Node) -> list[tuple[str, int]]:
        """The functions the path runs through, in order, each with the byte where the path leaves it (or reaches the
        operation): what runs in that function before that byte runs before the operation."""
        out: dict[str, int] = {}
        for st in steps if isinstance(steps, list) else []:
            scope, at = (st.get("scope"), st.get("start_byte")) if isinstance(st, dict) else (None, None)
            node = g.nodes.get(scope) if isinstance(scope, str) else None
            if node is not None and node.type in FUNCTION_TYPES and isinstance(at, int):
                out[node.id] = at
        own, span = owner.get(op.id, ""), op.evidence.span
        if own and span is not None and span.start_byte is not None:
            out[own] = span.start_byte
        return list(out.items())

    def gates_for(frames: list[tuple[str, int]], spans: tuple[tuple[str, int, int], ...], tool: str | None) -> tuple[tuple[Gate, ...], frozenset[str]]:
        """The gate blocks code confirms run before the operation on this path, and every function it confirms does.
        Test code is never a gate."""
        blocks: list[Gate] = []
        before: set[str] = set()

        def add(file: str, first: int, last: int, why: str) -> None:
            first = max(1, first)
            shown = any(f == file and a <= first and last <= b for f, a, b in spans) or any(b[:3] == (file, first, last) for b in blocks)
            if not shown and not is_test_file(file) and len(blocks) < MAX_GATES:
                blocks.append((file, first, last, "gate", why))

        def add_fn(fid: str, why: str) -> None:
            node = g.nodes.get(fid)
            if node is not None:
                ev = node.evidence
                add(ev.file, ev.start_line, min(ev.end_line, ev.start_line + MAX_BLOCK_LINES), why)

        first = frames[0][0] if frames else ""
        name = g.nodes[first].name if first in g.nodes else first
        for holder in [first, *endpoints_of.get(first, [])] if first else []:  # framework guards: middleware, dependencies
            for gid in sorted(g.guards.get(holder, ())):
                before.add(gid)
                add_fn(gid, f"registered to run before {name}")
        for gid in sorted(set(approvals.get(tool, []))) if tool else []:
            before.add(gid)
            add_fn(gid, "approval gate on this tool")
        for fid, point in frames:
            fname = g.nodes[fid].name
            node = g.nodes[fid]
            for d in decorators(node):
                before |= g.reach(d, GATE_DEPTH)
                add_fn(d, f"decorates {fname}")
            for check, _ in g.ops.get(fid, ()):
                sp = check.evidence.span
                if check.attrs.get("operation") in GATE_OPS and sp is not None and sp.start_byte is not None and sp.start_byte < point:
                    ev = check.evidence
                    add(ev.file, ev.start_line - CONTEXT, ev.end_line + CONTEXT, f"a {check.attrs['operation']} call in {fname}, before the path goes on")
            for e in g.calls.get(fid, ()):
                sp = e.evidence.span
                if sp is None or sp.start_byte is None or sp.start_byte >= point:
                    continue
                before |= g.reach(e.target, GATE_DEPTH)
                if checks_in(e.target):
                    add_fn(e.target, f"called by {fname} at line {e.evidence.start_line}, before the path goes on")
        return tuple(blocks), frozenset(before - {f for f, _ in frames})

    ledger = PathLedger()
    reached: set[str] = set()
    places: list[tuple[PathRecord, object]] = []  # each record and the edge or node it is stored on
    for e in flows:
        op_name = e.attrs.get("sink_operation")
        op = g.nodes.get(e.target)
        if not isinstance(op_name, str) or op_name not in DANGEROUS or op is None:
            continue
        reached.add(op.id)
        source = g.nodes.get(e.source)
        trust = str(e.attrs.get("trust", ""))
        filt, cleaned = filtering(e.attrs.get("path"), op_name)
        props: dict[str, JsonValue] = {
            "input_filtering": filt, "identity": identity(source), "approval": approval(source), "isolation": isolation(op),
            "authorisation": {"status": "not_checked"}, "limits": {"status": "not_checked"},
            "prompt_rules": rules.property_for(op.id) if rules is not None else {"status": "not_checked"},
        }  # fmt: skip
        why = reviewed(op.id)
        if why:
            state = "reviewed"
        elif cleaned:
            state, why = "ruled_out", f"sanitised for {', '.join(filt['neutralises'])} on the way by {', '.join(filt['cleaners'])}"  # type: ignore[call-overload,index,arg-type]
        elif op.id in cut:
            state, why = "blocked", "the trace into this operation was cut by a limit or a cycle"
        else:
            state, why = "unreviewed", "not yet looked at"
        spans = flow_spans(e.attrs.get("path"))
        frames = frames_of(e.attrs.get("path"), op)
        gates, before = gates_for(frames, spans, tool_of.get(e.source))
        rec = PathRecord(path_id(e.source, op.id), op.id, op_name, e.source, str(e.attrs.get("kind", "")), trust, severity(op_name, trust),
                         state, why, op.evidence.file, op.evidence.start_line, props, spans=spans, gates=gates, before=before,
                         frames=tuple(f for f, _ in frames))  # fmt: skip
        ledger.paths.append(rec)
        places.append((rec, e))
    for op in sorted((n for n in g.nodes.values() if n.attrs.get("operation") in DANGEROUS and n.id not in reached and "#source" not in n.id), key=lambda n: n.id):
        if op.type == NodeType.SOURCE:
            continue
        op_name = str(op.attrs["operation"])
        props = {"input_filtering": {"status": "not_applicable"}, "identity": {"status": "not_applicable"}, "approval": {"status": "not_applicable"},
                 "isolation": isolation(op), "authorisation": {"status": "not_checked"}, "limits": {"status": "not_checked"},
                 "prompt_rules": rules.property_for(op.id) if rules is not None else {"status": "not_checked"}}  # fmt: skip
        why, blocked_by = reviewed(op.id), ""
        hit = None if why else blocker(op.id)
        if why:
            state = "reviewed"
        elif op.id in cut:
            state, why = "blocked", "the trace into this operation was cut by a limit or a cycle"
        elif hit is not None:
            gp, callee = hit
            state, why, blocked_by = "blocked", f"its function may be called through a call nobody could follow ({gp.file}:{gp.line})", f"resolve:{gp.subject}:{callee}"
            if all(i.id != blocked_by for i in ledger.pending):  # the same key the call resolver reads the answer by
                ledger.pending.append(PendingItem("resolve_call", blocked_by, gp.subject, f"the call {callee} could not be followed, and it may be how {op.id} is reached",
                                                  file=gp.file, line=gp.line))  # fmt: skip
        else:
            state = "unreviewed"
            why = f"no known way in: the parameters of {uncalled[op.id]} reach it but nothing calls that function" if op.id in uncalled else "no known way in; reviewed as if reachable, after the paths with one"
        spans = op_spans(op)
        frames = frames_of(None, op)
        gates, before = gates_for(frames, spans, None)
        rec = PathRecord(path_id("", op.id), op.id, op_name, "", "no_known_way_in", "", severity(op_name, "attacker"), state, why,
                         op.evidence.file, op.evidence.start_line, props, blocked_by, spans=spans, gates=gates, before=before,
                         frames=tuple(f for f, _ in frames))  # fmt: skip
        ledger.paths.append(rec)
        places.append((rec, op))
    review_paths(ledger, root, answers, redact, g.nodes)
    with store.batch():
        for rec, place in places:
            if isinstance(place, Edge):
                store.upsert_edge(place.model_copy(update={"attrs": {**place.attrs, "coverage": rec.as_json()}}))
            elif isinstance(place, Node):
                store.upsert_node(place.model_copy(update={"attrs": {**place.attrs, "coverage": rec.as_json()}}))
    rank = {s: i for i, s in enumerate(SEVERITIES)}
    ledger.paths.sort(key=lambda p: (rank[p.severity], not p.source, p.operation_node, p.source))
    return ledger



if TYPE_CHECKING:
    from vibesecure.l1.answers import AnswerStore
    from vibesecure.l2.prompt_rules import RuleLedger

__all__ = ["DANGEROUS", "OPEN_SEVERITIES", "STATES", "PathLedger", "PathRecord", "account_paths", "path_id"]
