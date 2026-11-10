"""Run all of L1 on a repo: inventory, classification, link and store."""

from collections.abc import Callable
from typing import TypeVar
from dataclasses import dataclass, field
from pathlib import Path

from vibesecure.cache.content_hash_cache import ContentHashCache, default_cache_dir
from vibesecure.graph.store import GraphStore
from vibesecure.l0.coverage import classify, package_bin_files
from vibesecure.l0.scan import L0Result
from vibesecure.l1.answers import AnswerStore
from vibesecure.l1.capabilities import AI_CAPABILITIES
from vibesecure.l1.classify import ClassifiedPackage, ClassifyContext, classify_inventory, mapping_coverage, uses_by_package
from vibesecure.l1.config import ConfigIngest, ingest
from vibesecure.l1.endpoints import EndpointDef, find_endpoints
from vibesecure.l1.entrypoints import EntryResult, build_entrypoints
from vibesecure.l1.gaps import ANALYSIS_FAILED, Gap, Ledger, build_ledger
from vibesecure.l1.installed import read_installed
from vibesecure.l1.inventory import MAX_FILE_BYTES, Inventory, add_uses, build_inventory
from vibesecure.l1.harness import AgentContext, HarnessResult, build_harness
from vibesecure.l1.harness.agent_runtime import agent_runtime_facts
from vibesecure.l1.harness.prompt_files import build_prompt_files
from vibesecure.l1.sql.read import SchemaResult, read_schema
from vibesecure.l1.labels import LabelContext, LabelResult, label_symbols
from vibesecure.l1.link import (
    LinkStats, link, attach_file_findings, link_cli_inputs, link_components, link_config, link_launch_points, link_runtime_inputs, link_test_intent, link_endpoints, link_entrypoints, link_harness, link_operations, link_schema, link_sides, package_id,
)  # fmt: skip
from vibesecure.l1.operations import OperationGraph, build_operations
from vibesecure.l1.registry import Fetch, http_fetch
from vibesecure.l1.registry_check import RegistryResult, check_registry
from vibesecure.l1.components import Component, find_components
from vibesecure.l1.credential_files import find_credential_files
from vibesecure.l1.dependencies import PackageDeps, dependency_facts
from vibesecure.l1.manifests import read_declared
from vibesecure.l1.runtime_inputs import EnvInput, EnvRead, find_env_reads, group_env_inputs
from vibesecure.l1.cli_inputs import CliInputs, find_cli_flags
from vibesecure.l1.intent import FunctionIntent, find_test_intent
from vibesecure.l1.launch import LaunchPoint, find_launch_points
from vibesecure.l1.pending import PendingItem, collect_pending, docs_not_asked, docs_only_packages, labels_not_asked
from vibesecure.l1.harness.mcp_scanner import McpScanResult, scan_tool_descriptions
from vibesecure.l1.residue import ResidueResult, resolve_gaps
from vibesecure.l1.resolve import CodeGraph, build_code_graph, typed_uses
from vibesecure.l1.sides import SideResult, build_sides
from vibesecure.l1.timing import PhaseClock
from vibesecure.l1.slices import RedactMap, redaction_map

@dataclass
class L1Result:
    inventory: Inventory
    classified: list[ClassifiedPackage]
    link: LinkStats
    config: ConfigIngest
    config_counts: dict[str, int]
    labels: LabelResult = field(default_factory=LabelResult)
    operations: OperationGraph = field(default_factory=OperationGraph)
    harness: HarnessResult = field(default_factory=HarnessResult)
    entry: EntryResult = field(default_factory=EntryResult)
    sides: SideResult = field(default_factory=SideResult)
    schema: SchemaResult = field(default_factory=SchemaResult)
    ledger: Ledger = field(default_factory=Ledger)
    residue: ResidueResult = field(default_factory=ResidueResult)
    timings: dict[str, float] = field(default_factory=dict)  # seconds per phase
    registry: RegistryResult = field(default_factory=RegistryResult)  # do the packages asked for exist (hallucinated names)
    components: list[Component] = field(default_factory=list)  # the apps, services and packages in the repo
    dependencies: dict[str, PackageDeps] = field(default_factory=dict)  # package key -> direct, dev, versions, pulled in by
    env_inputs: list[EnvInput] = field(default_factory=list)  # environment variables and what each read does when one is missing
    mcp_scan: McpScanResult = field(default_factory=McpScanResult)  # tool descriptions checked by mcp-scanner (static, offline)
    pending: list[PendingItem] = field(default_factory=list)  # judgements nobody has given: unreviewed, not clean
    labels_not_asked: dict[str, int] = field(default_factory=dict)  # package -> library functions no path could need a label for (step 3)
    docs_not_asked: dict[str, int] = field(default_factory=dict)  # package -> questions not asked: it is used only in the documentation site
    launch_points: list[LaunchPoint] = field(default_factory=list)  # non-route entry points: console scripts, main guards, library-registered functions
    cli_inputs: CliInputs = field(default_factory=CliInputs)  # command-line flags
    test_intent: dict[str, FunctionIntent] = field(default_factory=dict)  # what the repo's tests expect of the functions they call
    code_graph: CodeGraph | None = None
    endpoints: list[EndpointDef] = field(default_factory=list)

    @property
    def mapped(self) -> tuple[int, int]:
        return mapping_coverage(self.classified)

    def ai_components(self) -> list[ClassifiedPackage]:
        return [
            c for c in self.classified
            if any(cap.tag in AI_CAPABILITIES or cap.proposed_tag for cap in c.capabilities)
        ]  # fmt: skip


T = TypeVar("T")


def redactions(l0: L0Result | None) -> RedactMap:
    if l0 is None:
        return {}
    return redaction_map(
        [(f.evidence.file, f.evidence.start_line, f.evidence.end_line) for f in l0.findings if f.source_tool == "gitleaks"]
    )


def _soft(stage: str, fn: Callable[[], T], empty: T, failed: list[Gap]) -> T:
    """Run a stage whose result can safely be empty. If our own code crashes on this repo, the scan goes on without
    the stage's facts and the failure is recorded as a gap, so the verdict says the scan is incomplete (never clean)."""
    try:
        return fn()
    except Exception as exc:  # noqa: BLE001
        failed.append(Gap(f"{stage}: not analysed ({type(exc).__name__}: {exc})", ANALYSIS_FAILED, stage, detail=type(exc).__name__))
        return empty


def _server_sources(root: Path, inventory: Inventory) -> dict[str, bytes]:
    """The files with package use sites: the only places a route registration can be."""
    out: dict[str, bytes] = {}
    for file in sorted({u.file for u in inventory.uses}):
        try:
            data = (root / file).read_bytes()
        except OSError:
            continue
        if len(data) <= MAX_FILE_BYTES:
            out[file] = data
    return out


def run_l1(
    root: Path,
    files: list[str],
    store: GraphStore,
    cache: ContentHashCache | None,
    l0: L0Result | None = None,
    fetch: Fetch | None = http_fetch,
    work_dir: Path | None = None,
    ts_server: Callable[[], Path | None] | None = None,
    pglast: Callable[[], Path | None] | None = None,
    mcp_scanner: Callable[[], Path] | None = None,
    progress: Callable[[str, float], None] | None = None,
    answers: AnswerStore | None = None,
    on_demand_resolution: bool = False,  # True (the scan command): role and call items are listed only when a check meets them (D3, D10)
) -> L1Result:
    clock = PhaseClock(on_done=progress)
    inventory = build_inventory(root, files, cache)
    installed = read_installed(root, files)
    clock.mark("inventory")
    ctx = ClassifyContext(root=root, cache=cache, fetch=fetch, redact=redactions(l0), answers=answers)
    # The call graph first: calls it attributes to packages through types are real uses that the
    # syntax pass cannot see, and classification needs them as evidence.
    code_graph = build_code_graph(root, files, inventory, work_dir or default_cache_dir() / "work", ts_server=ts_server)
    inventory = add_uses(inventory, typed_uses(code_graph, inventory))
    clock.mark("call graph")
    classified = classify_inventory(inventory, installed, ctx)
    registry = check_registry(root, files, inventory, fetch, cache)
    components = find_components(root, files)
    dependencies = dependency_facts(l0.dependencies if l0 else [], read_declared(root, files)[0], {c.name for c in components if c.name})
    clock.mark("classify packages")
    package_ids = {p.key: package_id(p.ecosystem, p.name) for p in inventory.packages}
    entry = build_entrypoints(code_graph, find_endpoints(_server_sources(root, inventory), inventory, classified),
                              inventory, classified, package_ids)  # fmt: skip
    endpoints = entry.endpoints
    clock.mark("routes")
    failed: list[Gap] = []  # stages that crashed on this repo (see _soft)
    launch_points: list[LaunchPoint] = _soft("launch points", lambda: find_launch_points(root, files, code_graph, endpoints), [], failed) if code_graph is not None else []
    cli_inputs = _soft("command-line flags", lambda: find_cli_flags(code_graph), CliInputs(), failed) if code_graph is not None else CliInputs()
    test_intent: dict[str, FunctionIntent] = _soft("test intent", lambda: find_test_intent(root, files, code_graph), {}, failed) if code_graph is not None else {}
    # Dynamic calls the coding agent has answered for (resolve_call items, listed when a check is blocked by one).
    residue = resolve_gaps(code_graph, AgentContext(root=root, cache=cache, redact=ctx.redact, answers=answers), endpoints, launch_points)
    clock.mark("dynamic calls")
    kept = package_bin_files(root, files)
    unvendored = [f for f in files if classify(f, kept)[0] != "vendored"]
    sides = build_sides(root, unvendored, code_graph, inventory, endpoints)
    clock.mark("browser vs server")
    labels = label_symbols(code_graph, inventory, classified, LabelContext(root=root, cache=cache, redact=ctx.redact, answers=answers))
    clock.mark("label library calls")
    operations = build_operations(code_graph, labels, package_ids)
    clock.mark("operations")
    env_reads: list[EnvRead] = _soft("environment reads", lambda: find_env_reads(root, unvendored), [], failed)
    harness = build_harness(code_graph, labels, operations, endpoints, AgentContext(
        root=root, cache=cache, redact=ctx.redact, answers=answers, on_demand=on_demand_resolution,
    ), browser_files=frozenset(f for f, s in sides.files.items() if s.side in ("browser", "both")),
        env_reads=env_reads)  # fmt: skip
    clock.mark("harness (agents, tools, flows)")
    prompt_files = build_prompt_files(root, unvendored, operations)
    harness.nodes += prompt_files.nodes
    harness.edges += prompt_files.edges
    harness.counts["prompts"] += prompt_files.prompt_files
    harness.counts["prompt_files"] += prompt_files.prompt_files
    clock.mark("prompt files")
    harness.nodes += _soft("credential files", lambda: find_credential_files(root, unvendored), [], failed)  # credentials the project saves to a file in the user's home folder
    if code_graph is not None:  # model calls that go through a library running an agent with tools of its own, and the limiting settings seen
        runtime: dict[str, dict[str, object]] = _soft("agent runtime settings", lambda: agent_runtime_facts(code_graph, [*operations.nodes, *harness.nodes], classified), {}, failed)
        for call_id, facts in runtime.items():
            harness.attr_updates.setdefault(call_id, {})["agent_runtime"] = facts
    clock.mark("agent runtime settings")
    mcp_scan = scan_tool_descriptions(harness.nodes, work_dir or default_cache_dir() / "work", mcp_scanner, root)
    clock.mark("MCP tool scan")
    config = ingest(root, unvendored)
    env_inputs = group_env_inputs(env_reads, {v.name: list(v.defined_in) for v in config.env_vars})
    schema = _soft("SQL schema", lambda: read_schema(root, unvendored, pglast), SchemaResult(), failed)
    ledger = build_ledger(code_graph, inventory, classified, entry, harness)
    ledger.gaps.extend(failed)
    clock.mark("config, SQL, ledger")
    with store.batch():
        stats = link(store, inventory, classified, l0.findings if l0 else [], l0.coverage if l0 else None, code_graph, dependencies)
        link_endpoints(store, endpoints)
        link_entrypoints(store, entry)
        link_operations(store, operations)
        link_harness(store, harness)
        counts = link_config(store, config)
        link_sides(store, sides, config)
        link_schema(store, schema, harness.store_access)
        attach_file_findings(store, stats.unattached)
        for finding in [*registry.findings, *mcp_scan.findings]:  # on the package or tool node the finding is about
            store.upsert_finding(finding)
            if store.get_node(finding.node_ids[0]) is not None:
                store.attach_finding(finding.node_ids[0], finding.id)
        link_runtime_inputs(store, env_inputs, code_graph)
        link_launch_points(store, launch_points)
        link_cli_inputs(store, cli_inputs)
        link_test_intent(store, test_intent)
        link_components(store, components)
    clock.mark("store graph")
    versions = {p.key: (p.versions[-1] if p.versions else "") for p in inventory.packages}
    uses = uses_by_package(inventory)
    docs_only = docs_only_packages(code_graph, uses, components)
    pending = collect_pending(code_graph, labels, classified, [] if on_demand_resolution else harness.roles.unreviewed, uses, versions, harness.label_needed, docs_only)
    not_asked = labels_not_asked(code_graph, labels, classified, harness.label_needed)
    pending += harness.pending  # loops and model calls handed tools, waiting for the agent's `agent` answer
    return L1Result(
        inventory=inventory, pending=pending, mcp_scan=mcp_scan, classified=classified, link=stats,
        config=config, config_counts=counts, code_graph=code_graph, endpoints=endpoints,
        labels=labels, operations=operations, harness=harness, entry=entry, sides=sides, schema=schema, ledger=ledger, residue=residue, timings=dict(clock.seconds), registry=registry, components=components, dependencies=dependencies, env_inputs=env_inputs, launch_points=launch_points, cli_inputs=cli_inputs, test_intent=test_intent,
        labels_not_asked=not_asked, docs_not_asked=docs_not_asked(code_graph, labels, classified, docs_only),
    )  # fmt: skip


def add_scanner_results(store: GraphStore, l1: L1Result, root: Path, files: list[str], l0: L0Result) -> None:
    """The scanners that ran in the background have finished: put their findings and the dependency tree into the map
    the scan already built (the checks never read either, so they did not wait). Linking upserts by id, so the graph
    ends the same as a scan that waited for every scanner."""
    l1.dependencies = dependency_facts(l0.dependencies, read_declared(root, files)[0], {c.name for c in l1.components if c.name})
    with store.batch():
        stats = link(store, l1.inventory, l1.classified, l0.findings, l0.coverage, l1.code_graph, l1.dependencies)
        attach_file_findings(store, stats.unattached)
    l1.link = stats
