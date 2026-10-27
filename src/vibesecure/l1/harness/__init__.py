"""Agent anatomy: the AI parts a repo builds from its own code.

Prompts and context (prompts.py), agent loops, tools, gates and approval routes (agents.py), and
route dependencies (guards.py), assembled here. Every gap is counted: a model call whose prompt
could not be traced, a loop the model could not judge. The report shows them; nothing missing is
ever read as safe.
"""

from collections import Counter
from dataclasses import dataclass, field

from vibesecure.l1.endpoints import EndpointDef
from vibesecure.l1.gaps import AGENT_UNJUDGED, PROMPT_UNTRACED, UNKNOWN_ENTRY, Gap
from vibesecure.l1.resolvers.entries import EntryResult, resolve_entries
from vibesecure.l1.harness.agents import AgentContext, build_agents
from vibesecure.l1.harness.content import ContentTracer
from vibesecure.l1.harness.flows import Callback, Sink, build_flows
from vibesecure.l1.harness.flows import config as flow_config
from vibesecure.l1.harness.prompts import _store_names
from vibesecure.l1.harness.guards import build_guards
from vibesecure.l1.harness.prompts import build_prompts
from vibesecure.l1.labels import LabelResult
from vibesecure.l1.operations import OperationGraph
from vibesecure.l1.resolve.callgraph import CodeGraph, ExternalCall
from vibesecure.schema.graph import Edge, Node


@dataclass(frozen=True)
class StoreAccess:
    """A labelled database or vector-store call and the stores (tables, collections) it names."""

    node_id: str
    operation: str
    names: tuple[str, ...]
    file: str


@dataclass
class HarnessResult:
    store_access: list[StoreAccess] = field(default_factory=list)
    entries: EntryResult = field(default_factory=EntryResult)
    nodes: list[Node] = field(default_factory=list)
    edges: list[Edge] = field(default_factory=list)
    counts: Counter[str] = field(default_factory=Counter)
    gaps: list[Gap] = field(default_factory=list)

    def summary(self) -> str:
        c = self.counts
        parts = [f"{c[k]} {label}" for k, label in (
            ("agents", "agent loop(s)"), ("tools", "tool(s)"), ("gates", "gate(s)"), ("approval_routes", "approval route(s)"),
            ("prompts", "prompt(s)"), ("context_edges", "context source link(s)"), ("memories", "memory store(s)"),
            ("guarded_routes", "route(s) with dependencies"), ("sources", "untrusted source(s)"), ("flows", "untrusted flow(s)"),
        ) if c[k]]  # fmt: skip
        return ", ".join(parts) or "nothing found"


def build_harness(
    cg: CodeGraph | None,
    labels: LabelResult,
    operations: OperationGraph,
    endpoints: list[EndpointDef],
    ctx: AgentContext,
    browser_files: frozenset[str] = frozenset(),
    config_files: list[str] | None = None,
) -> HarnessResult:
    res = HarnessResult()
    if cg is None or cg.flow is None:
        return res
    guards = build_guards(cg, endpoints)
    res.edges += guards.edges
    res.counts["guarded_routes"] = guards.routes_with_dependencies
    if not operations.nodes:
        return res
    by_span: dict[tuple[str, int, int], ExternalCall] = {(x.file, x.start_byte, x.end_byte): x for x in cg.externals}
    op_by_end: dict[tuple[str, int], str] = {}
    op_index: dict[str, tuple[str, str, str, int]] = {}
    for node in operations.nodes:
        op = node.attrs.get("operation")
        span = node.evidence.span
        if not isinstance(op, str) or span is None or span.start_byte is None or span.end_byte is None:
            continue
        ext = by_span.get((node.evidence.file, span.start_byte, span.end_byte))
        if ext is None:
            continue
        op_by_end[(ext.file, ext.end_byte)] = node.id
        op_index[node.id] = (op, ext.caller, ext.file, ext.start_byte)
    # Agents first: their tools are where prompt tracing stops (a tool's output is a tool result).
    op_tools = {n.id for n in operations.nodes if n.type.value == "Tool"}
    agents = build_agents(cg, op_index, endpoints, ctx, known_tools=op_tools)
    res.nodes += agents.nodes
    res.edges += agents.edges
    res.counts.update({"agents": agents.agents, "tools": agents.tools, "gates": agents.gates, "approval_routes": agents.approval_routes})
    res.gaps += [Gap(f"agent loop not judged: {u}", AGENT_UNJUDGED, u.split(":")[0]) for u in agents.unresolved]
    tools = {str(n.attrs["function"]): "tool_result" for n in [*agents.nodes, *operations.nodes] if n.type.value == "Tool" and "function" in n.attrs}
    tracing: dict[tuple[str, int], tuple[ExternalCall, str]] = {(x.file, x.end_byte): (x, lab.operation) for x in cg.externals if x.via != "decorator" and (lab := labels.get(x)) is not None}
    tracer = ContentTracer(cg, tracing, stops=tools)
    prompts = build_prompts(cg, labels, op_by_end, tracer)
    res.nodes += prompts.nodes
    res.edges += prompts.edges
    res.counts.update({"prompts": prompts.prompts, "context_edges": prompts.context_edges, "memories": prompts.memories})
    # A model call nothing was traced into is a gap, not an empty prompt.
    fed = {e.source for e in prompts.edges}
    for nid, (op, caller, file, _start) in sorted(op_index.items()):
        if op in ("llm_call", "agent_run") and nid not in fed:
            inputs = prompts.entry_inputs.get(nid)
            res.gaps.append(Gap(f"{nid}: prompt not traced" + (f" past parameter(s) {', '.join(inputs[:3])}" if inputs else ""), PROMPT_UNTRACED, nid, file, 0))
    # Untrusted data: sources traced back from every sink's data arguments.
    sink_ops = set(flow_config().get("sink_operations", []))
    sinks: list[Sink] = []
    for n in operations.nodes:
        span = n.evidence.span
        call = by_span.get((n.evidence.file, span.start_byte, span.end_byte)) if span is not None and span.start_byte is not None and span.end_byte is not None else None
        wanted = n.attrs.get("data_arguments")
        if call is not None and n.attrs.get("operation") in sink_ops:
            sinks.append(Sink(n.id, str(n.attrs["operation"]), call, tuple(str(a) for a in wanted) if isinstance(wanted, list) else ()))
    reads: list[Sink] = []
    for n in operations.nodes:
        span = n.evidence.span
        call = by_span.get((n.evidence.file, span.start_byte, span.end_byte)) if span is not None and span.start_byte is not None and span.end_byte is not None else None
        if call is not None and n.attrs.get("operation") in ("db_read", "vector_query"):
            reads.append(Sink(n.id, str(n.attrs["operation"]), call, ()))
    tool_fns = {str(n.attrs["function"]): n.id for n in [*agents.nodes, *operations.nodes] if n.type.value == "Tool" and "function" in n.attrs}
    callback_ops = flow_config().get("callback_operations", {})
    callbacks: dict[str, Callback] = {}
    for x in cg.externals:
        lab = labels.get(x)
        registered = op_by_end.get((x.file, x.end_byte))
        if lab is not None and lab.operation in callback_ops and registered is not None:
            for fn in x.function_args:
                callbacks.setdefault(fn, Callback(registered, callback_ops[lab.operation]["kind"], callback_ops[lab.operation]["trust"]))
    # No tool stops here: tracing a sink's data into a tool's code must reach the tool's own parameters.
    flow_tracer = ContentTracer(cg, tracing)
    flows = build_flows(cg, sinks, reads, op_by_end, endpoints, tool_fns, callbacks, browser_files, flow_tracer)
    # Uncalled functions that reach a risky call: a model may prove that outside data arrives through one.
    unknown = [g for g in flows.gaps if g.kind == UNKNOWN_ENTRY]
    if unknown:
        proven = resolve_entries(cg, unknown, ctx, config_files or [])
        res.entries = proven
        if proven.found:
            extra = {f: Callback(f, e.source_kind, e.trust, model=True, confidence=e.confidence) for f, e in proven.found.items()}
            flows = build_flows(cg, sinks, reads, op_by_end, endpoints, tool_fns, {**callbacks, **extra}, browser_files, flow_tracer)
    for access in [*sinks, *reads]:
        if access.operation in ("db_read", "db_write", "vector_query", "vector_write"):
            names = tuple(sorted(_store_names(flow_tracer, cg, access.call, access.operation)))
            if names:
                res.store_access.append(StoreAccess(access.node_id, access.operation, names, access.call.file))
    res.gaps += flows.gaps
    res.nodes += flows.nodes
    res.edges += flows.edges
    res.counts.update({"sources": flows.sources, "flows": flows.flows, **{f"flows_{k}": v for k, v in flows.by_kind.items()}})
    # Inputs from parameters nobody passes: kept on the model call node for the untrusted-input stage.
    updated: list[Node] = []
    for node in operations.nodes:
        if node.id in prompts.entry_inputs:
            updated.append(node.model_copy(update={"attrs": {**node.attrs, "entry_inputs": sorted(set(prompts.entry_inputs[node.id]))[:20]}}))
    res.nodes += updated
    return res


__all__ = ["AgentContext", "HarnessResult", "build_harness"]
