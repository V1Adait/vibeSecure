"""Run all of L1 on a repo: draw the map from the code alone, store it.

Every stage reads syntax and text; none resolves types, follows a call through a value or asks a
model, so the whole map takes seconds (decided 2026-11-11). What needs reasoning is left to the
review (l2/assumptions.py), which reads the code of the areas this map picks.
"""

from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, TypeVar

from vibesecure.cache.content_hash_cache import ContentHashCache
from vibesecure.graph.store import GraphStore
from vibesecure.l0.coverage import classify, package_bin_files
from vibesecure.l0.scan import L0Result
from vibesecure.l1.components import Component, find_components
from vibesecure.l1.config import ConfigIngest, ingest
from vibesecure.l1.credential_files import find_credential_files
from vibesecure.l1.dependencies import PackageDeps, dependency_facts
from vibesecure.l1.endpoints import EndpointDef, file_routes, find_endpoints
from vibesecure.l1.filefacts import FileFacts, build_file_facts
from vibesecure.l1.floorplan import build_floorplan, command_files
from vibesecure.l1.httpcalls import CallMatch, HttpCall, RouteRef, match_calls
from vibesecure.l1.inventory import MAX_FILE_BYTES, Inventory, build_inventory
from vibesecure.l1.link import (
    LinkStats, attach_file_findings, link, link_components, link_config, link_endpoints, link_http_calls, link_local_imports, link_operations,
    link_runtime_inputs, link_schema, package_id,
)  # fmt: skip
from vibesecure.l1.localimports import local_imports
from vibesecure.l1.manifests import read_declared
from vibesecure.l1.operations import OperationGraph, build_operations
from vibesecure.l1.prompt_files import build_prompt_files
from vibesecure.l1.registry import Fetch, http_fetch
from vibesecure.l1.registry_check import RegistryResult, check_registry
from vibesecure.l1.runtime_inputs import EnvInput, EnvRead, find_env_reads, group_env_inputs
from vibesecure.l1.slices import RedactMap, redaction_map
from vibesecure.l1.sql.read import SchemaResult, read_schema
from vibesecure.l1.timing import PhaseClock
from vibesecure.schema.graph import Node


@dataclass
class L1Result:
    inventory: Inventory
    link: LinkStats
    config: ConfigIngest
    config_counts: dict[str, int]
    floorplan: dict[str, Any] = field(default_factory=dict)  # the map: parts, connections, ways in, flows (l1/floorplan.py)
    facts: dict[str, FileFacts] = field(default_factory=dict)
    operations: OperationGraph = field(default_factory=OperationGraph)
    endpoints: list[EndpointDef] = field(default_factory=list)
    requests: list[CallMatch] = field(default_factory=list)  # a request in one file matched to a route in another
    schema: SchemaResult = field(default_factory=SchemaResult)
    timings: dict[str, float] = field(default_factory=dict)  # seconds per phase
    registry: RegistryResult = field(default_factory=RegistryResult)  # do the packages asked for exist (hallucinated names)
    components: list[Component] = field(default_factory=list)  # the apps, services and packages in the repo
    dependencies: dict[str, PackageDeps] = field(default_factory=dict)  # package key -> direct, dev, versions, pulled in by
    env_inputs: list[EnvInput] = field(default_factory=list)  # environment variables and what each read does when one is missing
    commands: dict[str, str] = field(default_factory=dict)  # file -> the command a manifest names it as
    prompt_files: int = 0
    failed: list[str] = field(default_factory=list)  # stages our own code crashed in on this repo: the scan is incomplete, never clean


T = TypeVar("T")


def redactions(l0: L0Result | None) -> RedactMap:
    if l0 is None:
        return {}
    return redaction_map(
        [(f.evidence.file, f.evidence.start_line, f.evidence.end_line) for f in l0.findings if f.source_tool == "gitleaks"]
    )


def _soft(stage: str, fn: Callable[[], T], empty: T, failed: list[str]) -> T:
    """Run a stage whose result can safely be empty. If our own code crashes on this repo, the scan goes on without
    the stage's facts and the failure is recorded, so the verdict says the scan is incomplete (never clean)."""
    try:
        return fn()
    except Exception as exc:  # noqa: BLE001
        failed.append(f"{stage}: not analysed ({type(exc).__name__}: {str(exc)[:120]})")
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


def _routes(root: Path, inventory: Inventory, facts: dict[str, FileFacts]) -> list[EndpointDef]:
    found = find_endpoints(_server_sources(root, inventory), inventory)
    for file, ff in facts.items():
        symbols = {d.symbol: (d.start_line, d.end_line, d.start_byte, d.end_byte) for d in ff.definitions if "." not in d.symbol}
        found += file_routes(file, symbols)
    return sorted({(e.file, e.method, e.path): e for e in found}.values(), key=lambda e: (e.file, e.start_byte, e.method))


def run_l1(
    root: Path,
    files: list[str],
    store: GraphStore,
    cache: ContentHashCache | None,
    l0: L0Result | None = None,
    fetch: Fetch | None = http_fetch,
    pglast: Callable[[], Path | None] | None = None,
    progress: Callable[[str, float], None] | None = None,
) -> L1Result:
    clock = PhaseClock(on_done=progress)
    failed: list[str] = []
    kept = package_bin_files(root, files)
    own = [f for f in files if classify(f, kept)[0] != "vendored"]
    inventory = build_inventory(root, files, cache)
    clock.mark("packages and imports")
    facts = build_file_facts(root, files, cache)
    clock.mark("files and functions")
    registry = check_registry(root, files, inventory, fetch, cache)
    components = find_components(root, files)
    dependencies = dependency_facts(l0.dependencies if l0 else [], read_declared(root, files)[0], {c.name for c in components if c.name})
    clock.mark("package registry")
    endpoints: list[EndpointDef] = _soft("routes", lambda: _routes(root, inventory, facts), [], failed)
    imports: dict[tuple[str, str], int] = _soft("imports between files", lambda: local_imports(root, own, inventory), {}, failed)
    routes = [RouteRef(e.file, e.method, (e.mounted_at or "") + e.path, e.start_line) for e in endpoints]
    calls = {file: [HttpCall(r.path, r.method, r.line) for r in ff.requests] for file, ff in facts.items() if ff.requests}
    requests: list[CallMatch] = _soft("requests to routes", lambda: match_calls(calls, routes), [], failed) if routes else []
    clock.mark("routes and connections")
    package_ids = {p.key: package_id(p.ecosystem, p.name) for p in inventory.packages}
    operations = _soft("dangerous calls", lambda: build_operations(inventory, facts, package_ids), OperationGraph(), failed)
    prompt_files = _soft("prompt files", lambda: build_prompt_files(root, own, operations), None, failed)
    credential_nodes: list[Node] = _soft("credential files", lambda: find_credential_files(root, own), [], failed)
    clock.mark("dangerous calls")
    env_reads: list[EnvRead] = _soft("environment reads", lambda: find_env_reads(root, own), [], failed)
    config = ingest(root, own)
    env_inputs = group_env_inputs(env_reads, {v.name: list(v.defined_in) for v in config.env_vars})
    schema = _soft("SQL schema", lambda: read_schema(root, own, pglast), SchemaResult(), failed)
    commands: dict[str, str] = _soft("commands", lambda: command_files(root, own), {}, failed)
    clock.mark("config and SQL")
    with store.batch():
        stats = link(store, inventory, facts, l0.findings if l0 else [], l0.coverage if l0 else None, dependencies)
        stats.local_import_edges = link_local_imports(store, imports)
        link_endpoints(store, endpoints)
        link_http_calls(store, requests)
        link_operations(store, operations)
        for node in [*(prompt_files.nodes if prompt_files is not None else []), *credential_nodes]:
            store.upsert_node(node)
        for edge in prompt_files.edges if prompt_files is not None else []:
            store.upsert_edge(edge)
        counts = link_config(store, config)
        link_schema(store, schema)
        attach_file_findings(store, stats.unattached)
        for finding in registry.findings:  # on the package node the finding is about
            store.upsert_finding(finding)
            if store.get_node(finding.node_ids[0]) is not None:
                store.attach_finding(finding.node_ids[0], finding.id)
        link_runtime_inputs(store, env_inputs, facts)
        link_components(store, components)
    clock.mark("store")
    floorplan = build_floorplan(root.name or str(root), facts, inventory, imports, endpoints, operations, requests, components, config, commands)
    clock.mark("map")
    return L1Result(
        inventory=inventory, link=stats, config=config, config_counts=counts, floorplan=floorplan, facts=facts, operations=operations, endpoints=endpoints,
        requests=requests, schema=schema, timings=dict(clock.seconds), registry=registry, components=components, dependencies=dependencies,
        env_inputs=env_inputs, commands=commands, prompt_files=prompt_files.prompt_files if prompt_files is not None else 0, failed=failed,
    )  # fmt: skip


def add_scanner_results(store: GraphStore, l1: L1Result, root: Path, files: list[str], l0: L0Result) -> None:
    """The scanners that ran in the background have finished: put their findings and the dependency tree into the map
    the scan already built (the map never reads either, so it did not wait). Linking upserts by id, so the graph
    ends the same as a scan that waited for every scanner."""
    l1.dependencies = dependency_facts(l0.dependencies, read_declared(root, files)[0], {c.name for c in l1.components if c.name})
    with store.batch():
        stats = link(store, l1.inventory, l1.facts, l0.findings, l0.coverage, l1.dependencies)
        attach_file_findings(store, stats.unattached)
    stats.local_import_edges = l1.link.local_import_edges
    l1.link = stats
