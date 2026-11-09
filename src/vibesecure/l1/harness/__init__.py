"""Agent anatomy: the AI parts a repo builds from its own code.

Prompts and context (prompts.py), agent loops, tools, gates and approval routes (agents.py), and
route dependencies (guards.py), assembled here. Every gap is counted: a model call whose prompt
could not be traced, a loop the model could not judge. The report shows them; nothing missing is
ever read as safe.
"""

from collections import Counter
from dataclasses import dataclass, field
from typing import Any

from vibesecure.l1.endpoints import EndpointDef
from vibesecure.l1.gaps import AGENT_UNJUDGED, PROMPT_UNTRACED, ROLE_UNREVIEWED, Gap
from vibesecure.l1.harness.agents import AgentContext, build_agents
from vibesecure.l1.pending import PendingItem
from vibesecure.l1.harness.concurrency import build_concurrency
from vibesecure.l1.harness.content import ContentTracer
from vibesecure.l1.harness.defences import build_defences
from vibesecure.l1.harness.failures import failure_grid
from vibesecure.l1.harness.flows import Callback, Sink, build_flows
from vibesecure.l1.harness.label_needs import calls_a_path_needs
from vibesecure.l1.harness.flows import config as flow_config
from vibesecure.l1.harness.prompts import _store_names
from vibesecure.l1.harness.guards import build_guards
from vibesecure.l1.harness.identity import build_identity
from vibesecure.l1.harness.inputs import build_param_inputs
from vibesecure.l1.harness.prompts import build_prompts
from vibesecure.l1.harness.record import build_records
from vibesecure.l1.harness.roles import RoleResult, add_role_operations, candidates as role_candidates, label_roles, role_attrs
from vibesecure.l1.harness.tools import enrich_tools
from vibesecure.l1.labels import LabelResult
from vibesecure.l1.operations import OperationGraph
from vibesecure.l1.resolve.callgraph import CodeGraph, ExternalCall
from vibesecure.l1.runtime_inputs import EnvRead
from vibesecure.schema.graph import Edge, Node, NodeType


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
    nodes: list[Node] = field(default_factory=list)
    edges: list[Edge] = field(default_factory=list)
    counts: Counter[str] = field(default_factory=Counter)
    gaps: list[Gap] = field(default_factory=list)
    attr_updates: dict[str, dict[str, Any]] = field(default_factory=dict)  # attributes to merge into nodes the harness did not create
    roles: RoleResult = field(default_factory=RoleResult)  # D10 labels of the repo's own functions
    pending: list[PendingItem] = field(default_factory=list)  # agent judgements waiting for the coding agent
    # (file, end byte) of the unlabelled library calls a path could need a label for (label_needs.py); None: not worked out
    label_needed: frozenset[tuple[str, int]] | None = None

    def summary(self) -> str:
        c = self.counts
        parts = [f"{c[k]} {label}" for k, label in (
            ("agents", "agent loop(s)"), ("tools", "tool(s)"), ("gates", "gate(s)"), ("approval_routes", "approval route(s)"),
            ("prompts", "prompt(s)"), ("context_edges", "context source link(s)"), ("memories", "memory store(s)"),
            ("guarded_routes", "route(s) with dependencies"), ("spawns", "spawned task(s)"), ("shared_state", "shared variable(s)"), ("sources", "untrusted source(s)"), ("flows", "untrusted flow(s)"),
        ) if c[k]]  # fmt: skip
        return ", ".join(parts) or "nothing found"


def build_harness(
    cg: CodeGraph | None,
    labels: LabelResult,
    operations: OperationGraph,
    endpoints: list[EndpointDef],
    ctx: AgentContext,
    browser_files: frozenset[str] = frozenset(),
    env_reads: list[EnvRead] | None = None,
) -> HarnessResult:
    res = HarnessResult()
    if cg is None or cg.flow is None:
        return res
    guards = build_guards(cg, endpoints)
    res.edges += guards.edges
    res.counts["guarded_routes"] = guards.routes_with_dependencies
    by_span: dict[tuple[str, int, int], ExternalCall] = {(x.file, x.start_byte, x.end_byte): x for x in cg.externals}
    # Before the early return below: shared state matters in an app that makes no labelled call.
    concurrency = build_concurrency(cg, operations, endpoints, by_span)
    res.nodes += concurrency.nodes
    res.edges += concurrency.edges
    res.counts.update({"spawns": concurrency.spawns, "shared_state": concurrency.shared_state, "concurrent_writes": concurrency.concurrent_writes})
    if not operations.nodes:  # nothing labelled yet (often the first round on unknown libraries): no paths, same filter
        res.label_needed = calls_a_path_needs(cg, labels, [], ContentTracer(cg, {}))
        return res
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
    res.pending += agents.pending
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
    param_inputs = build_param_inputs(cg, endpoints, tool_fns)
    res.nodes += param_inputs.nodes
    res.edges += param_inputs.edges
    res.counts.update({"request_params": param_inputs.request_params, "tool_params": param_inputs.tool_params})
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
    # Uncalled functions that reach a risky call stay `unknown_entry` gaps: nothing here guesses who calls them.
    for access in [*sinks, *reads]:
        if access.operation in ("db_read", "db_write", "vector_query", "vector_write"):
            names = tuple(sorted(_store_names(flow_tracer, cg, access.call, access.operation)))
            if names:
                res.store_access.append(StoreAccess(access.node_id, access.operation, names, access.call.file))
    res.label_needed = calls_a_path_needs(cg, labels, flows.edges, flow_tracer)  # step 3: ask only what a path could need
    res.gaps += flows.gaps
    res.nodes += flows.nodes
    res.edges += flows.edges
    res.counts.update({"sources": flows.sources, "flows": flows.flows, **{f"flows_{k}": v for k, v in flows.by_kind.items()}})
    # Inputs from parameters nobody passes: kept on the model call node for the untrusted-input stage.
    # The harness record of each model call, gathered from everything above. The call nodes were
    # linked with the operations; the copies added here overwrite them at link time.
    # Role labels (D10, option A): repo functions on a request's way in that are checks. They become
    # operations at their call sites, so everything below treats them like a library call.
    handlers = {ep.handler_id or f"{ep.file}::{ep.handler}" for ep in endpoints}
    res.roles = label_roles(cg, ctx, role_candidates(cg, handlers, guards.edges, [e for e in res.edges if "path" in e.attrs]))
    role_nodes, role_edges = add_role_operations(operations, cg, res.roles.labels)
    res.nodes += role_nodes
    res.edges += role_edges
    operations = OperationGraph(nodes=[*operations.nodes, *role_nodes], edges=[*operations.edges, *role_edges], by_operation=operations.by_operation, tools=operations.tools, doubtful=operations.doubtful)
    res.gaps += [Gap(f"{fn}: role not reviewed (it sits on a request's way in and nobody has said whether it is a check)", ROLE_UNREVIEWED, fn) for fn in res.roles.unreviewed[:20]]
    res.counts["role_labels"] = len(res.roles.labels)
    # Tools as full objects: description, parameters, privilege and approver. Run after the role labels,
    # so a tool that reaches a labelled check lists it. Tools made by agent analysis are replaced in
    # place; tools made from a labelled call are linked before the harness, so the copy added here
    # overwrites them.
    enriched = {n.id: n for n in enrich_tools(cg, [n for n in [*agents.nodes, *operations.nodes] if n.type == NodeType.TOOL], operations, agents.edges, param_inputs)}
    res.nodes = [enriched.pop(n.id, n) if n.type == NodeType.TOOL else n for n in res.nodes]
    res.nodes += list(enriched.values())
    # Identity and tenancy (D9): merged into nodes other stages created, at link time.
    identity = build_identity(cg, operations, endpoints, res.edges, [n for n in res.nodes if n.type == NodeType.MEMORY], env_reads or [], {f: label.operation for f, label in res.roles.labels.items()})
    for function, label in res.roles.labels.items():  # the role on the function itself, which also covers a guard the framework calls
        identity.setdefault(function, {}).update(role_attrs(label))
    for op_id, facts in failure_grid(cg, operations, res.gaps).items():  # what the code does when each labelled call fails
        identity.setdefault(op_id, {}).update(facts)
    for function in res.roles.unreviewed:  # candidates nobody has labelled: a check that meets one asks for its role (D10 option B)
        identity.setdefault(function, {})["role_candidate"] = True
    res.attr_updates = identity
    memory_tenancy = {k: str(v["tenancy"]["keyed_by_identity"]) for k, v in identity.items() if "tenancy" in v and "keyed_by_identity" in v["tenancy"]}
    res.counts["entry_points_with_identity"] = sum(1 for v in identity.values() if v.get("identity", {}).get("identity_source") == "auth_check")
    records = build_records({n.id: n for n in [*operations.nodes, *res.nodes]}, [*operations.edges, *res.edges], memory_tenancy)
    for call_id, defences in build_defences(cg, operations, [*operations.edges, *res.edges]).items():
        if call_id in records:
            records[call_id]["defences"] = defences
    updated: list[Node] = []
    for node in operations.nodes:
        additions: dict[str, Any] = {}
        if node.id in prompts.entry_inputs:
            additions["entry_inputs"] = sorted(set(prompts.entry_inputs[node.id]))[:20]
        if node.id in records:
            additions["harness"] = records[node.id]
        if additions:
            updated.append(node.model_copy(update={"attrs": {**node.attrs, **additions}}))
    res.nodes += updated
    res.counts["model_call_records"] = len(records)
    return res


__all__ = ["AgentContext", "HarnessResult", "build_harness"]
