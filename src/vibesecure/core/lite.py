"""Map-lite: the part of the repo map the core scan needs, and flows only inside the selected slices.

The full L1 spends most of its time (83% on deepteam) in the whole-repo harness: agent loops, prompts, tools,
gates, memory, identity, concurrency, one model judgement per agent. The core scan needs only: the call graph, the
labelled library calls (operations), routes, and, for the functions it will read, where untrusted data comes from.
So this module builds the first three once and computes flows (`harness/flows.build_flows`, unchanged) only for
risky calls inside the functions that slice selection picked, plus the functions on their paths (1 to 3 hops).
Not built here: the harness, prompt files, residue labelling of unexplained calls, sides, config, SQL schema,
registry check, mcp-scanner, components, dependency tree, launch points, CLI flags, test intent.
"""

from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

from vibesecure.cache.content_hash_cache import ContentHashCache, default_cache_dir
from vibesecure.graph.store import GraphStore
from vibesecure.l0.scan import L0Result
from vibesecure.l1.classify import ClassifiedPackage, ClassifyContext, classify_inventory
from vibesecure.l1.endpoints import EndpointDef, find_endpoints
from vibesecure.l1.entrypoints import EntryResult, build_entrypoints
from vibesecure.l1.harness.content import ContentTracer
from vibesecure.l1.harness.flows import Callback, FlowResult, Sink, build_flows
from vibesecure.l1.harness.flows import config as flow_config
from vibesecure.l1.installed import read_installed
from vibesecure.l1.cli_inputs import CliInputs, find_cli_flags
from vibesecure.l1.inventory import Inventory, add_uses, build_inventory
from vibesecure.l1.launch import LaunchPoint, find_launch_points
from vibesecure.l1.labels import LabelContext, LabelResult, label_symbols
from vibesecure.l1.link import link, link_endpoints, link_entrypoints, link_operations, package_id
from vibesecure.l1.operations import OperationGraph, build_operations
from vibesecure.l1.pipeline import ModelSetup, _server_sources, redactions
from vibesecure.l1.registry import Fetch, http_fetch
from vibesecure.l1.resolve import CodeGraph, build_code_graph, typed_uses
from vibesecure.l1.resolve.callgraph import ExternalCall
from vibesecure.l1.slices import RedactMap
from vibesecure.l1.timing import PhaseClock
from vibesecure.model.budget import Budget


@dataclass
class LiteMap:
    inventory: Inventory
    classified: list[ClassifiedPackage]
    code_graph: CodeGraph | None
    labels: LabelResult
    operations: OperationGraph
    endpoints: list[EndpointDef]
    entry: EntryResult
    redact: RedactMap
    clock: PhaseClock
    flows: FlowResult = field(default_factory=FlowResult)
    launch_points: list[LaunchPoint] = field(default_factory=list)  # console scripts, main guards, library-registered functions
    cli_inputs: CliInputs = field(default_factory=CliInputs)  # argparse flags and the functions that parse them
    tool_functions: dict[str, str] = field(default_factory=dict)  # tool function id -> tool node id
    sinks_in_scope: int = 0
    sinks_total: int = 0


def build_lite(
    root: Path,
    files: list[str],
    store: GraphStore,
    cache: ContentHashCache | None,
    l0: L0Result | None,
    models: ModelSetup,
    budget: Budget,
    fetch: Fetch | None = http_fetch,
    work_dir: Path | None = None,
    ts_server: Callable[[], Path | None] | None = None,
    progress: Callable[[str, float], None] | None = None,
) -> LiteMap:
    clock = PhaseClock(on_done=progress, spend=lambda: budget.cost_usd)
    redact = redactions(l0)
    inventory = build_inventory(root, files, cache)
    installed = read_installed(root, files)
    clock.mark("inventory")
    ctx = ClassifyContext(
        root=root, adapter=models.adapter, budget=budget, model=models.model, cache=cache, fetch=fetch, redact=redact,
        decisions=models.decisions, decisions_model=models.decisions_model,
    )  # fmt: skip
    code_graph = build_code_graph(root, files, inventory, work_dir or default_cache_dir() / "work", ts_server=ts_server)
    inventory = add_uses(inventory, typed_uses(code_graph, inventory))
    clock.mark("call graph")
    classified = classify_inventory(inventory, installed, ctx)
    clock.mark("classify packages (model)")
    package_ids = {p.key: package_id(p.ecosystem, p.name) for p in inventory.packages}
    entry = build_entrypoints(code_graph, find_endpoints(_server_sources(root, inventory), inventory, classified), inventory, classified, package_ids)
    clock.mark("routes")
    label_ctx = LabelContext(
        root=root, adapter=models.adapter, budget=budget, model=models.model, cache=cache, redact=redact,
        decisions=models.decisions, decisions_model=models.decisions_model,
    )  # fmt: skip
    labels = label_symbols(code_graph, inventory, classified, label_ctx)
    clock.mark("label library calls (model)")
    operations = build_operations(code_graph, labels, package_ids)
    with store.batch():
        link(store, inventory, classified, [], None, code_graph, {})
        link_endpoints(store, entry.endpoints)
        link_entrypoints(store, entry)
        link_operations(store, operations)
    launch_points: list[LaunchPoint] = []
    cli_inputs = CliInputs()
    try:  # the gate's command-line facts; a crash here must not stop the scan (the gate then says "unconfirmed")
        launch_points = find_launch_points(root, files, code_graph, entry.endpoints)
        cli_inputs = find_cli_flags(code_graph)
    except Exception:  # noqa: BLE001
        pass
    clock.mark("store map")
    tools = {str(n.attrs["function"]): n.id for n in operations.nodes if n.type.value == "Tool" and "function" in n.attrs}
    return LiteMap(inventory, classified, code_graph, labels, operations, entry.endpoints, entry, redact, clock,
                   launch_points=launch_points, cli_inputs=cli_inputs, tool_functions=tools)


def make_tracer(lite: LiteMap) -> ContentTracer | None:
    cg = lite.code_graph
    if cg is None or cg.flow is None:
        return None
    tracing: dict[tuple[str, int], tuple[ExternalCall, str]] = {(x.file, x.end_byte): (x, lab.operation) for x in cg.externals if x.via != "decorator" and (lab := lite.labels.get(x)) is not None}
    return ContentTracer(cg, tracing)


def flows_in_scope(lite: LiteMap, store: GraphStore, scope: set[str]) -> FlowResult:
    """Untrusted-data flows for the risky calls whose enclosing function is in `scope` (the selected slices and their paths)."""
    cg = lite.code_graph
    if cg is None or cg.flow is None or not lite.operations.nodes:
        return FlowResult()
    by_span: dict[tuple[str, int, int], ExternalCall] = {(x.file, x.start_byte, x.end_byte): x for x in cg.externals}
    op_by_end: dict[tuple[str, int], str] = {}
    calls: dict[str, tuple[ExternalCall, str]] = {}
    for node in lite.operations.nodes:
        op, span = node.attrs.get("operation"), node.evidence.span
        if not isinstance(op, str) or span is None or span.start_byte is None or span.end_byte is None:
            continue
        ext = by_span.get((node.evidence.file, span.start_byte, span.end_byte))
        if ext is not None:
            op_by_end[(ext.file, ext.end_byte)] = node.id
            calls[node.id] = (ext, op)
    sink_ops = set(flow_config().get("sink_operations", []))
    sinks: list[Sink] = []
    reads: list[Sink] = []
    total = 0
    for node in lite.operations.nodes:
        entry = calls.get(node.id)
        if entry is None:
            continue
        ext, op = entry
        if op in sink_ops:
            total += 1
            if ext.caller in scope:
                wanted = node.attrs.get("data_arguments")
                sinks.append(Sink(node.id, op, ext, tuple(str(a) for a in wanted) if isinstance(wanted, list) else ()))
        elif op in ("db_read", "vector_query") and ext.caller in scope:
            reads.append(Sink(node.id, op, ext, ()))
    lite.sinks_total, lite.sinks_in_scope = total, len(sinks)
    tool_fns = {str(n.attrs["function"]): n.id for n in lite.operations.nodes if n.type.value == "Tool" and "function" in n.attrs}
    callback_ops = flow_config().get("callback_operations", {})
    callbacks: dict[str, Callback] = {}
    for x in cg.externals:
        lab = lite.labels.get(x)
        registered = op_by_end.get((x.file, x.end_byte))
        if lab is not None and lab.operation in callback_ops and registered is not None:
            for fn in x.function_args:
                callbacks.setdefault(fn, Callback(registered, callback_ops[lab.operation]["kind"], callback_ops[lab.operation]["trust"]))
    tracing: dict[tuple[str, int], tuple[ExternalCall, str]] = {(x.file, x.end_byte): (x, lab.operation) for x in cg.externals if x.via != "decorator" and (lab := lite.labels.get(x)) is not None}
    flows = build_flows(cg, sinks, reads, op_by_end, lite.endpoints, tool_fns, callbacks, frozenset(), ContentTracer(cg, tracing))
    with store.batch():
        for n in flows.nodes:
            store.upsert_node(n)
        for e in flows.edges:
            store.upsert_edge(e)
    lite.flows = flows
    return flows
