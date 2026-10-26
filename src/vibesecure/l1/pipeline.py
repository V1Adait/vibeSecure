"""Run all of L1 on a repo: inventory, classification, link and store."""

import os
from dataclasses import dataclass, field
from pathlib import Path

from vibesecure.cache.content_hash_cache import ContentHashCache, default_cache_dir
from vibesecure.graph.store import GraphStore
from vibesecure.l0.coverage import classify
from vibesecure.l0.scan import L0Result
from vibesecure.l1.capabilities import AI_CAPABILITIES
from vibesecure.l1.classify import ClassifiedPackage, ClassifyContext, classify_inventory, mapping_coverage
from vibesecure.l1.config import ConfigIngest, ingest
from vibesecure.l1.endpoints import EndpointDef, find_endpoints
from vibesecure.l1.installed import read_installed
from vibesecure.l1.inventory import MAX_FILE_BYTES, Inventory, build_inventory
from vibesecure.l1.link import LinkStats, link, link_config, link_endpoints, link_mapping
from vibesecure.l1.mapping import FunctionMap, map_functions
from vibesecure.l1.registry import Fetch, http_fetch
from vibesecure.l1.resolve import CodeGraph, build_code_graph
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
    maps: list[FunctionMap]
    config: ConfigIngest
    config_counts: dict[str, int]
    mapped_nodes: int = 0
    mapped_edges: int = 0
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


def _redactions(l0: L0Result | None) -> RedactMap:
    if l0 is None:
        return {}
    return redaction_map(
        [(f.evidence.file, f.evidence.start_line, f.evidence.end_line) for f in l0.findings if f.source_tool == "gitleaks"]
    )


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
) -> L1Result:
    models = models or model_setup()
    budget = budget or Budget()
    inventory = build_inventory(root, files, cache)
    installed = read_installed(root, files)
    ctx = ClassifyContext(
        root=root, adapter=models.adapter, budget=budget, model=models.model, cache=cache, fetch=fetch,
        redact=_redactions(l0), decisions=models.decisions, decisions_model=models.decisions_model,
    )  # fmt: skip
    classified = classify_inventory(inventory, installed, ctx)
    code_graph = build_code_graph(root, files, inventory, work_dir or default_cache_dir() / "work")
    endpoints = find_endpoints(_server_sources(root, inventory), inventory, classified)
    maps = map_functions(inventory, classified, ctx)
    config = ingest(root, [f for f in files if classify(f)[0] != "vendored"])
    with store.batch():
        stats = link(store, inventory, classified, l0.findings if l0 else [], l0.coverage if l0 else None, code_graph)
        link_endpoints(store, endpoints)
        nodes, edges = link_mapping(store, maps)
        counts = link_config(store, config)
    return L1Result(
        inventory=inventory, classified=classified, link=stats, budget=budget, models=models,
        maps=maps, config=config, config_counts=counts, mapped_nodes=nodes, mapped_edges=edges,
        code_graph=code_graph, endpoints=endpoints,
    )  # fmt: skip
