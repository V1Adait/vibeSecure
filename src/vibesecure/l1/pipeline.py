"""Run all of L1 on a repo: inventory, classification, link and store."""

import os
from collections.abc import Callable
from typing import TypeVar
from pathlib import PurePosixPath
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
from vibesecure.l1.runtime_inputs import EnvInput, find_env_reads, group_env_inputs
from vibesecure.l1.cli_inputs import CliInputs, find_cli_flags
from vibesecure.l1.intent import FunctionIntent, find_test_intent
from vibesecure.l1.launch import LaunchPoint, find_launch_points
from vibesecure.l1.pending import PendingItem, collect_pending
from vibesecure.l1.harness.mcp_scanner import McpScanResult, scan_tool_descriptions
from vibesecure.l1.residue import ResidueResult, label_gaps, resolve_gaps
from vibesecure.l1.resolvers.entries import CONFIG_SUFFIXES
from vibesecure.l1.resolve import CodeGraph, build_code_graph, typed_uses
from vibesecure.l1.sides import SideResult, build_sides
from vibesecure.l1.timing import PhaseClock
from vibesecure.l1.slices import RedactMap, redaction_map
from vibesecure.model.adapter import KEY_ENV_VAR, ModelAdapter, ModelUnavailable, OpenRouterAdapter
from vibesecure.model.budget import Budget
from vibesecure.model.decisions import DEFAULT_DECISIONS_MODEL, DecisionsAdapter, OpenRouterDecisions

DEFAULT_EXTRACTION_MODEL = "deepseek/deepseek-v4-flash"


@dataclass
class ModelSetup:
    adapter: ModelAdapter | None
    decisions: DecisionsAdapter | None
    model: str
    decisions_model: str
    note: str  # why there is no model, or which models are in use


def model_setup(use_model: bool = True) -> ModelSetup:
    """Models from the environment. No key (or --no-model) means deterministic-only mapping."""
    model = os.environ.get("VIBESECURE_MODEL", DEFAULT_EXTRACTION_MODEL)
    decisions_model = os.environ.get("VIBESECURE_CLASSIFIER_MODEL", DEFAULT_DECISIONS_MODEL)
    if not use_model:
        return ModelSetup(None, None, model, decisions_model, "model use switched off (--no-model)")
    if not os.environ.get(KEY_ENV_VAR):
        return ModelSetup(None, None, model, decisions_model, f"no model key ({KEY_ENV_VAR} is not set)")
    try:
        return ModelSetup(OpenRouterAdapter(), OpenRouterDecisions(), model, decisions_model, f"{model} + {decisions_model}")
    except ModelUnavailable as exc:
        return ModelSetup(None, None, model, decisions_model, str(exc))


@dataclass
class L1Result:
    inventory: Inventory
    classified: list[ClassifiedPackage]
    link: LinkStats
    budget: Budget
    models: ModelSetup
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
    dollars: dict[str, float] = field(default_factory=dict)  # model cost (USD) per phase
    registry: RegistryResult = field(default_factory=RegistryResult)  # do the packages asked for exist (hallucinated names)
    components: list[Component] = field(default_factory=list)  # the apps, services and packages in the repo
    dependencies: dict[str, PackageDeps] = field(default_factory=dict)  # package key -> direct, dev, versions, pulled in by
    env_inputs: list[EnvInput] = field(default_factory=list)  # environment variables and what each read does when one is missing
    mcp_scan: McpScanResult = field(default_factory=McpScanResult)  # tool descriptions checked by mcp-scanner (static, offline)
    pending: list[PendingItem] = field(default_factory=list)  # judgements nobody has given: unreviewed, not clean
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
    models: ModelSetup | None = None,
    budget: Budget | None = None,
    fetch: Fetch | None = http_fetch,
    work_dir: Path | None = None,
    ts_server: Callable[[], Path | None] | None = None,
    pglast: Callable[[], Path | None] | None = None,
    mcp_scanner: Callable[[], Path] | None = None,
    progress: Callable[[str, float], None] | None = None,
    answers: AnswerStore | None = None,
    on_demand_resolution: bool = False,  # True (the scan command): the model resolves a call only when a check is blocked by it
) -> L1Result:
    models = models or model_setup()
    budget = budget or Budget()
    clock = PhaseClock(on_done=progress, spend=lambda: budget.cost_usd)
    inventory = build_inventory(root, files, cache)
    installed = read_installed(root, files)
    clock.mark("inventory")
    ctx = ClassifyContext(
        root=root, adapter=models.adapter, budget=budget, model=models.model, cache=cache, fetch=fetch,
        redact=redactions(l0), decisions=models.decisions, decisions_model=models.decisions_model, answers=answers,
    )  # fmt: skip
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
    launch_points = _soft("launch points", lambda: find_launch_points(root, files, code_graph, endpoints), [], failed) if code_graph is not None else []
    cli_inputs = _soft("command-line flags", lambda: find_cli_flags(code_graph), CliInputs(), failed) if code_graph is not None else CliInputs()
    test_intent = _soft("test intent", lambda: find_test_intent(root, files, code_graph), {}, failed) if code_graph is not None else {}
    # D3 option A: the model resolves a dynamic call only when a check is blocked by it (scan pass 2); this pass uses stored answers only.
    residue = resolve_gaps(code_graph, AgentContext(root=root, adapter=None if on_demand_resolution else models.adapter, budget=budget, model=models.model, cache=cache, redact=ctx.redact, answers=answers), endpoints, launch_points)
    clock.mark("dynamic calls (model)")
    kept = package_bin_files(root, files)
    unvendored = [f for f in files if classify(f, kept)[0] != "vendored"]
    sides = build_sides(root, unvendored, code_graph, inventory, endpoints)
    clock.mark("browser vs server")
    label_ctx = LabelContext(
        root=root, adapter=models.adapter, budget=budget, model=models.model, cache=cache, redact=ctx.redact,
        decisions=models.decisions, decisions_model=models.decisions_model, answers=answers,
    )  # fmt: skip
    labels = label_symbols(code_graph, inventory, classified, label_ctx)
    clock.mark("label library calls (model)")
    label_gaps(residue, code_graph, labels, label_ctx, endpoints)
    clock.mark("label unexplained calls (model)")
    operations = build_operations(code_graph, labels, package_ids)
    env_reads = _soft("environment reads", lambda: find_env_reads(root, unvendored), [], failed)
    harness = build_harness(code_graph, labels, operations, endpoints, AgentContext(
        root=root, adapter=models.adapter, budget=budget, model=models.model, cache=cache, redact=ctx.redact, answers=answers, on_demand=on_demand_resolution,
    ), browser_files=frozenset(f for f, s in sides.files.items() if s.side in ("browser", "both")),
        config_files=[f for f in unvendored if f.lower().endswith(CONFIG_SUFFIXES) or PurePosixPath(f).name.lower() == "procfile"], env_reads=env_reads)  # fmt: skip
    prompt_files = build_prompt_files(root, unvendored, operations)
    harness.nodes += prompt_files.nodes
    harness.edges += prompt_files.edges
    harness.counts["prompts"] += prompt_files.prompt_files
    harness.counts["prompt_files"] += prompt_files.prompt_files
    harness.nodes += _soft("credential files", lambda: find_credential_files(root, unvendored), [], failed)  # credentials the project saves to a file in the user's home folder
    if code_graph is not None:  # model calls that go through a library running an agent with tools of its own, and the limiting settings seen
        for call_id, facts in _soft("agent runtime settings", lambda: agent_runtime_facts(code_graph, [*operations.nodes, *harness.nodes], classified), {}, failed).items():
            harness.attr_updates.setdefault(call_id, {})["agent_runtime"] = facts
    mcp_scan = scan_tool_descriptions(harness.nodes, work_dir or default_cache_dir() / "work", mcp_scanner, root)
    clock.mark("agents, prompts, flows")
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
    pending = collect_pending(code_graph, labels, classified, [] if on_demand_resolution else harness.roles.unreviewed, models.adapter is not None, uses_by_package(inventory))
    return L1Result(
        inventory=inventory, pending=pending, mcp_scan=mcp_scan, classified=classified, link=stats, budget=budget, models=models,
        config=config, config_counts=counts, code_graph=code_graph, endpoints=endpoints,
        labels=labels, operations=operations, harness=harness, entry=entry, sides=sides, schema=schema, ledger=ledger, residue=residue, timings=dict(clock.seconds), dollars=dict(clock.dollars), registry=registry, components=components, dependencies=dependencies, env_inputs=env_inputs, launch_points=launch_points, cli_inputs=cli_inputs, test_intent=test_intent,
    )  # fmt: skip
