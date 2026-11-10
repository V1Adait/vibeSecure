"""Agents the repo builds itself: the loop, its tools, its gates and who can approve them.

Found from code first. An agent loop is a `for` or `while` loop whose body both reaches a model
call and reaches a dynamic dispatch (a call through a field, container or callback: how
hand-written agents run the tool the model picked). The dispatch sites near the loop are the
candidates for "runs the tool" and "decides whether it may run".

The model then reads the loop and those sites, once per loop, and says which site runs tools,
which is a gate, and what bounds the loop. Its quotes are checked against the code. Its answer
only sorts candidates the code already found; it never adds a function the code does not reach.

Two more facts come from the graph alone: a route that reaches tool execution without passing
through the agent loop is where a person approves (or bypasses) a deferred action, and a tool
whose code reaches another model call is one agent calling another (OWASP ASI07).
"""

from collections import defaultdict, deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import Literal

from tree_sitter import Node as TsNode

from vibesecure.l1.answers import AGENT_CONFIDENCE_CAP, AgentAnswer, AnswerStore
from vibesecure.l1.pending import PendingItem
from vibesecure.cache.content_hash_cache import ContentHashCache
from vibesecure.l1.endpoints import EndpointDef
from vibesecure.l1.resolve.callgraph import CallEdge, CodeGraph
from vibesecure.l1.resolve.flow import ValueFinder
from vibesecure.l1.slices import RedactMap, build_slice
from vibesecure.l1.untrusted import normalise_for_match
from vibesecure.schema.evidence import Evidence, Frozen, ResolvedBy, SyntaxSpan
from vibesecure.schema.graph import Edge, EdgeType, Node, NodeType

DISPATCH_KINDS = frozenset({"field", "container", "callback", "local", "closure"})
LOOP_TYPES = ("for_statement", "while_statement", "for_in_statement", "do_statement")
FUNCTION_TYPES = ("function_definition", "function_declaration", "method_definition", "arrow_function", "function_expression", "function", "generator_function")
NESTED_TYPES = (*FUNCTION_TYPES, "class_definition", "class_declaration", "class", "lambda")
REACH_LLM = 2
REACH_DISPATCH = 3
REACH_TOOL_TO_MODEL = 4


@dataclass(frozen=True)
class AgentContext:
    root: Path
    cache: ContentHashCache | None = None
    redact: RedactMap = field(default_factory=dict)
    answers: AnswerStore | None = None  # answers from the user's coding agent to earlier pending items
    on_demand: bool = False  # D3/D10 option A/B: nothing is asked up front; a check that is blocked or meets an unlabelled function asks


@dataclass
class AgentResult:
    nodes: list[Node] = field(default_factory=list)
    edges: list[Edge] = field(default_factory=list)
    agents: int = 0
    tools: int = 0
    gates: int = 0
    approval_routes: int = 0
    unresolved: list[str] = field(default_factory=list)
    pending: list[PendingItem] = field(default_factory=list)  # loops and model calls waiting for the coding agent's judgement


@dataclass
class _Loop:
    function: str
    node: TsNode
    ordinal: int
    sites: list[CallEdge]  # dispatch candidates reached from the loop


def _ev(file: str, start_line: int, end_line: int, start: int, end: int, method: str) -> Evidence:
    return Evidence(file=file, start_line=start_line, end_line=max(start_line, end_line),
                    span=SyntaxSpan(node_type="statement", start_byte=start, end_byte=end), extraction_method=method)  # fmt: skip


class _Graph:
    def __init__(self, cg: CodeGraph) -> None:
        self.callees: dict[str, set[str]] = defaultdict(set)
        for e in cg.edges:
            if e.kind != "handed_to":
                self.callees[e.caller].add(e.callee)

    def reach(self, start: set[str], depth: int, avoid: set[str] | None = None) -> set[str]:
        seen = set(start)
        queue = deque((s, 0) for s in start)
        while queue:
            n, d = queue.popleft()
            if d >= depth:
                continue
            for m in self.callees.get(n, ()):
                if m not in seen and not (avoid and m in avoid):
                    seen.add(m)
                    queue.append((m, d + 1))
        return seen


def _function_node(cg: CodeGraph, fn: str) -> TsNode | None:
    d = cg.definitions.get(fn)
    pf = cg.parsed.get(d.file) if d is not None else None
    if d is None or pf is None:
        return None
    node: TsNode | None = pf.root.descendant_for_byte_range(d.start_byte, d.end_byte)
    while node is not None and node.type not in FUNCTION_TYPES:
        node = node.parent
    return node


def _loops_in(fn_node: TsNode) -> list[TsNode]:
    out: list[TsNode] = []
    body = fn_node.child_by_field_name("body")
    stack = list(body.children) if body is not None else []
    while stack:
        n = stack.pop()
        if n.type in NESTED_TYPES:
            continue
        if n.type in LOOP_TYPES:
            out.append(n)
        stack.extend(n.children)
    return sorted(out, key=lambda n: n.start_byte)


def find_loops(cg: CodeGraph, llm_callers: set[str]) -> list[_Loop]:
    graph = _Graph(cg)
    dispatch_by_caller: dict[str, list[CallEdge]] = defaultdict(list)
    for e in cg.edges:
        if e.kind in DISPATCH_KINDS:
            dispatch_by_caller[e.caller].append(e)
    near_llm = graph.reach(llm_callers, 0)
    reaches_llm = {f for f in cg.definitions if graph.reach({f}, REACH_LLM) & near_llm}
    found: list[_Loop] = []
    for fn in sorted(reaches_llm):
        fn_node = _function_node(cg, fn)
        if fn_node is None:
            continue
        loops = _loops_in(fn_node)
        file = cg.definitions[fn].file
        for i, loop in enumerate(loops, start=1):
            inside = [s for s in cg.sites if s.file == file and s.caller == fn and loop.start_byte <= s.start_byte < loop.end_byte]
            targets = {t for s in inside for t in cg.site_targets.get(s.key, ())}
            ops_inside = any(s.caller in llm_callers for s in inside) and fn in llm_callers
            if not (ops_inside or graph.reach(targets, REACH_LLM - 1) & llm_callers):
                continue
            reached = graph.reach(targets, REACH_DISPATCH) | {fn}
            sites = [e for f in sorted(reached) for e in dispatch_by_caller.get(f, ()) if f != fn or loop.start_byte <= e.start_byte < loop.end_byte]
            if sites:
                found.append(_Loop(fn, loop, i, sites))
    # A loop nested in another qualifying loop of the same function is the same agent.
    outer = [lp for lp in found if not any(o is not lp and o.function == lp.function and o.node.start_byte <= lp.node.start_byte and lp.node.end_byte <= o.node.end_byte for o in found)]
    return outer


def _judge(cg: CodeGraph, loop: _Loop, ctx: AgentContext) -> tuple[AgentAnswer | None, str, dict[str, list[CallEdge]], str, PendingItem | None]:
    """(the coding agent's answer, loop code text, sites by id, why unresolved, the item to ask when there is no answer)."""
    d = cg.definitions[loop.function]
    first, last = loop.node.start_point[0] + 1, min(loop.node.end_point[0] + 1, loop.node.start_point[0] + 70)
    loop_slice = build_slice(ctx.root, d.file, first, last, ctx.redact, context=2)
    if loop_slice is None:
        return None, "", {}, "loop code unreadable", None
    by_site: dict[tuple[str, int], list[CallEdge]] = defaultdict(list)
    for e in loop.sites:
        by_site[(e.file, e.start_byte)].append(e)
    sites: dict[str, list[CallEdge]] = {}
    parts: list[str] = []
    texts = [loop_slice.text]
    for n, (_, edges) in enumerate(sorted(by_site.items()), start=1):
        sid = f"D{n}"
        sites[sid] = edges
        e0 = edges[0]
        sl = build_slice(ctx.root, e0.file, e0.start_line, e0.end_line, ctx.redact, context=6)
        reach = ", ".join(sorted({e.callee.split("::", 1)[1] for e in edges})[:12])
        parts.append(f"{sid} | {e0.file}:{e0.start_line} | can reach: {reach}\n{sl.numbered if sl else ''}")
        if sl is not None:
            texts.append(sl.text)
    subject = f"{loop.function}#loop:{loop.ordinal}"
    answer = ctx.answers.agent(subject) if ctx.answers is not None else None
    if answer is None:
        item = PendingItem("agent", f"agent:{subject}", subject, "a loop around a model call: nobody has said whether the model chooses tools it runs",
                           d.file, first, last, "call sites in or near the loop that run a function chosen at run time:\n\n" + "\n\n".join(parts))  # fmt: skip
        return None, "\n".join(texts), sites, "waiting for the coding agent", item
    return answer, "\n".join(texts), sites, "", None


def build_agents(
    cg: CodeGraph,
    op_nodes: dict[str, tuple[str, str, str, int]],  # node id -> (operation, caller, file, call start byte)
    endpoints: list[EndpointDef],
    ctx: AgentContext,
    known_tools: set[str] | None = None,
) -> AgentResult:
    res = AgentResult()
    if cg.flow is None:
        return res
    llm_ops = {nid: v for nid, v in op_nodes.items() if v[0] in ("llm_call", "agent_run")}
    llm_callers = {v[1] for v in llm_ops.values()}
    if not llm_callers:
        return res
    graph = _Graph(cg)
    finder = ValueFinder(cg.flow)
    tools_made: set[str] = set()
    loops = find_loops(cg, llm_callers)
    for loop in loops:
        answer, code, sites, why, item = _judge(cg, loop, ctx)
        if answer is None:
            res.unresolved.append(f"{loop.function}: {why}")
            if item is not None:
                res.pending.append(item)
            continue
        if not answer.is_agent_loop:
            continue
        d = cg.definitions[loop.function]
        agent_id, loop_id = f"{loop.function}#agent", f"{loop.function}#loop:{loop.ordinal}"
        limit = answer.step_limit_quote if len(answer.step_limit_quote) >= 4 and normalise_for_match(answer.step_limit_quote) in normalise_for_match(code) else ""
        deferral = answer.deferral_quote if len(answer.deferral_quote) >= 4 and normalise_for_match(answer.deferral_quote) in normalise_for_match(code) else ""
        conf = round(max(0.0, min(AGENT_CONFIDENCE_CAP, answer.confidence)), 3)
        lv = _ev(d.file, loop.node.start_point[0] + 1, loop.node.end_point[0] + 1, loop.node.start_byte, loop.node.end_byte, "agent loop (code) judged by the coding agent")
        res.nodes.append(Node(id=agent_id, type=NodeType.AGENT, name=d.qualname, evidence=lv, confidence=conf, resolved_by=ResolvedBy.MODEL,
                              attrs={"function": loop.function, "owasp_asi": ["ASI01", "ASI08", "ASI10"], "judged_by": "agent"}))  # fmt: skip
        res.nodes.append(Node(id=loop_id, type=NodeType.CONTROL_LOOP, name=f"loop in {d.qualname}", evidence=lv, confidence=conf, resolved_by=ResolvedBy.MODEL,
                              attrs={"bounded": bool(answer.bounded and limit), "step_limit": limit, "deferral": deferral,
                                     "owasp_asi": ["ASI08", "ASI10"]}))  # fmt: skip
        res.edges.append(Edge(source=agent_id, target=loop_id, type=EdgeType.INVOKES, evidence=lv, confidence=conf, resolved_by=ResolvedBy.MODEL))
        res.edges.append(Edge(source=loop.function, target=agent_id, type=EdgeType.INVOKES, evidence=lv, confidence=conf, resolved_by=ResolvedBy.MODEL))
        for nid, (op, caller, file, start) in llm_ops.items():
            if caller == loop.function and loop.node.start_byte <= start < loop.node.end_byte:
                res.edges.append(Edge(source=loop_id, target=nid, type=EdgeType.INVOKES, evidence=lv, confidence=conf, resolved_by=ResolvedBy.MODEL, attrs={"role": "model call"}))
        res.agents += 1
        roles = {o.id: o.role for o in answer.dispatch}
        run_sites = [e for sid, es in sites.items() if roles.get(sid) == "runs_tool" for e in es]
        gate_sites = [e for sid, es in sites.items() if roles.get(sid) == "gate" for e in es]
        tool_fns = sorted({e.callee for e in run_sites})
        gate_fns = sorted({e.callee for e in gate_sites})
        for fn in tool_fns:
            tid = f"{fn}#tool"
            if tid not in tools_made:
                tools_made.add(tid)
                e0 = next(e for e in run_sites if e.callee == fn)
                tdef = cg.definitions.get(fn)
                res.nodes.append(Node(id=tid, type=NodeType.TOOL, name=fn.split("::", 1)[1],
                                      evidence=_ev(tdef.file, tdef.start_line, tdef.end_line, tdef.start_byte, tdef.end_byte, "tool run by an agent loop") if tdef else lv,
                                      confidence=conf, resolved_by=ResolvedBy.MODEL,
                                      attrs={"function": fn, "dispatched_at": f"{e0.file}:{e0.start_line}", "owasp_asi": ["ASI02"]}))  # fmt: skip
                res.edges.append(Edge(source=tid, target=fn, type=EdgeType.INVOKES, evidence=lv, confidence=conf, resolved_by=ResolvedBy.MODEL))
                res.tools += 1
            res.edges.append(Edge(source=loop_id, target=tid, type=EdgeType.DELEGATES_TO, evidence=lv, confidence=conf, resolved_by=ResolvedBy.MODEL))
        pairs = _pair_gates(cg, finder, run_sites, gate_sites)
        for fn in gate_fns:
            gid = f"{fn}#gate"
            gdef = cg.definitions.get(fn)
            res.nodes.append(Node(id=gid, type=NodeType.APPROVAL_GATE, name=fn.split("::", 1)[1],
                                  evidence=_ev(gdef.file, gdef.start_line, gdef.end_line, gdef.start_byte, gdef.end_byte, "gate checked before a tool runs") if gdef else lv,
                                  confidence=conf, resolved_by=ResolvedBy.MODEL,
                                  attrs={"function": fn, "kind": "policy", "defers_to_a_person": bool(deferral), "owasp_asi": ["ASI09"]}))  # fmt: skip
            res.edges.append(Edge(source=gid, target=fn, type=EdgeType.INVOKES, evidence=lv, confidence=conf, resolved_by=ResolvedBy.MODEL))
            guarded = pairs.get(fn) or set()
            for tool_fn in sorted(guarded) if guarded else []:
                res.edges.append(Edge(source=f"{tool_fn}#tool", target=gid, type=EdgeType.GUARDED_BY, evidence=lv, confidence=conf, resolved_by=ResolvedBy.MODEL))
            if not guarded:
                res.edges.append(Edge(source=loop_id, target=gid, type=EdgeType.GUARDED_BY, evidence=lv, confidence=conf, resolved_by=ResolvedBy.MODEL))
            res.gates += 1
        # Routes that run tools without going through the loop: approval (or a bypass).
        runners = {e.caller for e in run_sites}
        for ep in endpoints:
            handler = ep.handler_id or f"{ep.file}::{ep.handler}"
            if handler == loop.function or handler not in cg.definitions:
                continue
            if graph.reach({handler}, 6, avoid={loop.function}) & runners:
                aid = f"{ep.node_id}#approval"
                gated = sorted({t for fn, ts in pairs.items() for t in ts})
                res.nodes.append(Node(id=aid, type=NodeType.APPROVAL_GATE, name=f"{ep.method} {ep.path}",
                                      evidence=_ev(ep.file, ep.start_line, ep.end_line, ep.start_byte, ep.end_byte, "route that runs tools outside the agent loop"),
                                      confidence=0.8, resolved_by=ResolvedBy.STATIC,
                                      attrs={"kind": "human_approval" if deferral else "runs_tools_outside_the_agent", "route": ep.node_id,
                                             "owasp_asi": ["ASI09"], "approves": [f"{t}#tool" for t in gated]}))  # fmt: skip
                res.edges.append(Edge(source=ep.node_id, target=aid, type=EdgeType.INVOKES, evidence=lv, confidence=0.8, resolved_by=ResolvedBy.STATIC))
                for t in gated or tool_fns:
                    res.edges.append(Edge(source=aid, target=f"{t}#tool", type=EdgeType.APPROVES, evidence=lv, confidence=0.8, resolved_by=ResolvedBy.STATIC))
                res.approval_routes += 1
        # Agent to agent: a tool whose code reaches another model call.
        for fn in tool_fns:
            for nid, (op, caller, *_rest) in llm_ops.items():
                if caller != loop.function and caller in graph.reach({fn}, REACH_TOOL_TO_MODEL):
                    res.edges.append(Edge(source=f"{fn}#tool", target=nid, type=EdgeType.DELEGATES_TO, evidence=lv, confidence=0.7, resolved_by=ResolvedBy.STATIC,
                                          attrs={"agent_to_agent": True, "owasp_asi": ["ASI07"]}))  # fmt: skip
        # Audit: the loop or its dispatch functions write logs or audit rows.
        near = {loop.function} | runners | {e.caller for e in gate_sites}
        near |= graph.reach(near, 1)
        for nid, (op, caller, *_rest) in op_nodes.items():
            if op in ("log", "db_write") and caller in near:
                res.edges.append(Edge(source=loop_id, target=nid, type=EdgeType.LOGS_TO, evidence=lv, confidence=0.7, resolved_by=ResolvedBy.STATIC, attrs={"audit": True}))
    _managed(cg, llm_ops, {lp.function for lp in loops}, set(known_tools or ()) | tools_made, ctx, res)
    return res


def _managed(
    cg: CodeGraph,
    llm_ops: dict[str, tuple[str, str, str, int]],
    skip_callers: set[str],
    known_tools: set[str],
    ctx: AgentContext,
    res: AgentResult,
) -> None:
    """A model call handed tools directly: the library may loop by itself (call the model, run the
    tool, call again). Whether it loops is a fact about the library function, so it is asked once per
    function, at one call, and the answer is used at every call of that function (decided 2026-11-10: the
    second benchmark asked it 364 times for a handful of functions). The quotes in an answer are still
    checked against each call's own code, and the tools are the functions each call was given."""
    by_span = {(x.file, x.start_byte): x for x in cg.externals}
    said: dict[tuple[str | None, str], AgentAnswer] = {}  # library function -> the answer given at one of its calls
    for nid, (op, caller, file, start) in sorted(llm_ops.items()):
        ext = by_span.get((file, start))
        own = ctx.answers.agent(nid) if ctx.answers is not None and ext is not None else None
        if own is not None and ext is not None:
            said.setdefault((ext.package, ext.symbol), own)
    asked: set[tuple[str | None, str]] = set()
    for nid, (op, caller, file, start) in sorted(llm_ops.items()):
        ext = by_span.get((file, start))
        if ext is None or not ext.function_args or caller in skip_callers:
            continue
        sl = build_slice(ctx.root, file, ext.start_line, min(ext.end_line, ext.start_line + 40), ctx.redact, context=2)
        if sl is None:
            res.unresolved.append(f"{nid}: call code unreadable")
            continue
        answer = (ctx.answers.agent(nid) if ctx.answers is not None else None) or said.get((ext.package, ext.symbol))
        if answer is None and (ext.package, ext.symbol) in asked:
            res.unresolved.append(f"{nid}: waiting for the answer about the same library function, asked at another call")
            continue
        if answer is None:
            asked.add((ext.package, ext.symbol))
            res.unresolved.append(f"{nid}: waiting for the coding agent")
            tools = ", ".join(fn.split("::", 1)[-1] for fn in ext.function_args)
            res.pending.append(PendingItem("agent", f"agent:{nid}", nid, "a model call handed tools: nobody has said whether the library loops on them by itself",
                                           file, ext.start_line, min(ext.end_line, ext.start_line + 40), f"functions handed to this call: {tools}"))  # fmt: skip
            continue
        if not answer.is_agent_loop:
            continue
        limit = answer.step_limit_quote if len(answer.step_limit_quote) >= 4 and normalise_for_match(answer.step_limit_quote) in normalise_for_match(sl.text) else ""
        deferral = answer.deferral_quote if len(answer.deferral_quote) >= 4 and normalise_for_match(answer.deferral_quote) in normalise_for_match(sl.text) else ""
        conf = round(max(0.0, min(AGENT_CONFIDENCE_CAP, answer.confidence)), 3)
        ev = _ev(file, ext.start_line, ext.end_line, ext.start_byte, ext.end_byte, "model call handed tools, judged by the coding agent")
        agent_id, loop_id = f"{nid}#agent", f"{nid}#loop"
        short = caller.split("::", 1)[-1]
        res.nodes.append(Node(id=agent_id, type=NodeType.AGENT, name=f"{short} (library loop)", evidence=ev, confidence=conf,
                              resolved_by=ResolvedBy.MODEL, attrs={"function": caller, "managed_by_library": True, "model_call": nid,
                                                                   "owasp_asi": ["ASI01", "ASI08", "ASI10"], "judged_by": "agent"}))  # fmt: skip
        res.nodes.append(Node(id=loop_id, type=NodeType.CONTROL_LOOP, name=f"library loop in {short}", evidence=ev, confidence=conf,
                              resolved_by=ResolvedBy.MODEL, attrs={"bounded": bool(answer.bounded and limit), "step_limit": limit, "deferral": deferral,
                                                                   "managed_by_library": True, "owasp_asi": ["ASI08", "ASI10"]}))  # fmt: skip
        res.edges.append(Edge(source=agent_id, target=loop_id, type=EdgeType.INVOKES, evidence=ev, confidence=conf, resolved_by=ResolvedBy.MODEL))
        res.edges.append(Edge(source=caller, target=agent_id, type=EdgeType.INVOKES, evidence=ev, confidence=conf, resolved_by=ResolvedBy.MODEL))
        res.edges.append(Edge(source=loop_id, target=nid, type=EdgeType.INVOKES, evidence=ev, confidence=conf, resolved_by=ResolvedBy.MODEL, attrs={"role": "model call"}))
        res.agents += 1
        for fn in ext.function_args:
            tid = f"{fn}#tool"
            tdef = cg.definitions.get(fn)
            if tid not in known_tools:
                known_tools.add(tid)
                res.nodes.append(Node(id=tid, type=NodeType.TOOL, name=fn.split("::", 1)[-1],
                                      evidence=_ev(tdef.file, tdef.start_line, tdef.end_line, tdef.start_byte, tdef.end_byte, "function handed to a model call") if tdef else ev,
                                      confidence=conf, resolved_by=ResolvedBy.MODEL,
                                      attrs={"function": fn, "handed_to": nid, "owasp_asi": ["ASI02"]}))  # fmt: skip
                res.edges.append(Edge(source=tid, target=fn, type=EdgeType.INVOKES, evidence=ev, confidence=conf, resolved_by=ResolvedBy.MODEL))
                res.tools += 1
            res.edges.append(Edge(source=loop_id, target=tid, type=EdgeType.DELEGATES_TO, evidence=ev, confidence=conf, resolved_by=ResolvedBy.MODEL))


def _pair_gates(cg: CodeGraph, finder: ValueFinder, run_sites: list[CallEdge], gate_sites: list[CallEdge]) -> dict[str, set[str]]:
    """gate function -> the tools it guards, when tool and gate are fields of one registry entry
    (`ToolSpec(run=delete_row, gate=confirm_first)`)."""
    assert cg.flow is not None
    ix = cg.flow
    fields: dict[tuple[str, int], tuple[str, str]] = {}
    for s in cg.sites:
        hit = ix.fields.get((s.file, s.callee.start_byte, s.callee.end_byte))
        if hit is not None:
            fields[(s.file, s.start_byte)] = hit
    run_fields = {fields[(e.file, e.start_byte)] for e in run_sites if (e.file, e.start_byte) in fields}
    gate_fields = {fields[(e.file, e.start_byte)] for e in gate_sites if (e.file, e.start_byte) in fields}
    out: dict[str, set[str]] = defaultdict(set)
    for cls, run_attr in run_fields:
        for gcls, gate_attr in gate_fields:
            if gcls != cls:
                continue
            order = ix.field_order.get(cls, ())
            for site in ix.constructions.get(cls, ()):
                def value(attr: str) -> set[str]:
                    arg = next((a for a in site.arguments if a.keyword == attr), None)
                    if arg is None and attr in order:
                        plain = [a for a in site.arguments if a.keyword is None]
                        arg = plain[order.index(attr)] if order.index(attr) < len(plain) else None
                    if arg is None:
                        return set()
                    return {v for v, _ in finder.values_of_expr(site.file, site.caller, arg.value.start_byte, arg.value.end_byte, arg.value.type)}
                for g in value(gate_attr):
                    out[g] |= value(run_attr)
    return out
