"""Stage F of L1: merge everything into the graph and attach the L0 findings.

Node ids follow the repo rule (file path plus symbol): `app/api.py::<module>` for a file,
`app/api.py::ChatService.run` for a function. A package is repo-wide rather than per file, so its id
is `pkg:<ecosystem>/<name>`.
"""

from collections import Counter, defaultdict
from dataclasses import dataclass

from typing import Any

from vibesecure.graph.store import GraphStore
from vibesecure.l0.coverage import CoverageReport
from vibesecure.l1.classify import ClassifiedPackage
from vibesecure.l1.inventory import Inventory, PackageRecord, PackageState
from vibesecure.l1.config import ConfigIngest
from vibesecure.l1.endpoints import EndpointDef
from vibesecure.l1.manifests import normalise_pypi
from vibesecure.l1.mapping import FunctionMap
from vibesecure.schema.evidence import Evidence, ResolvedBy, SyntaxSpan
from vibesecure.schema.finding import Finding
from vibesecure.schema.graph import Edge, EdgeType, Node, NodeType

_FILE_LEVEL = SyntaxSpan(node_type="file_level", start_byte=0, end_byte=0)


def package_id(ecosystem: str, name: str) -> str:
    return f"pkg:{ecosystem}/{name}"


def module_id(file: str) -> str:
    return f"{file}::<module>"


@dataclass
class LinkStats:
    modules: int = 0
    packages: int = 0
    functions: int = 0
    import_edges: int = 0
    invoke_edges: int = 0
    attached_findings: int = 0
    unattached_findings: int = 0

    def summary(self) -> str:
        return (
            f"{self.modules} modules, {self.packages} packages, {self.functions} functions, "
            f"{self.import_edges} import edges, {self.invoke_edges} usage edges, "
            f"{self.attached_findings} findings attached"
        )


def _evidence(file: str, line: int, end_line: int, start: int, end: int, method: str) -> Evidence:
    return Evidence(
        file=file, start_line=line, end_line=max(line, end_line),
        span=SyntaxSpan(node_type="statement", start_byte=start, end_byte=end), extraction_method=method,
    )  # fmt: skip


def _file_evidence(file: str, method: str) -> Evidence:
    return Evidence(file=file, start_line=1, end_line=1, span=_FILE_LEVEL, extraction_method=method)


def _package_attrs(pkg: PackageRecord, cls: ClassifiedPackage | None) -> dict[str, Any]:
    attrs: dict[str, Any] = {
        "ecosystem": pkg.ecosystem,
        "versions": list(pkg.versions),
        "state": pkg.state.value,
        "use_count": pkg.use_count,
        "use_kinds": dict(pkg.use_kinds),
        "declared_in": [f"{d.source} ({d.scope})" for d in pkg.declared],
        "undeclared": pkg.undeclared,
        "test_only": pkg.test_only,
        "possibly_dynamic": pkg.possibly_dynamic,
        "dynamic_hints": list(pkg.dynamic_hints),
    }
    if cls is not None:
        attrs.update(
            {
                "classification": cls.status,
                "summary": cls.summary,
                "capabilities": [
                    {
                        "tag": c.tag.value,
                        "proposed_tag": c.proposed_tag,
                        "code_backed": c.code_backed,
                        "conflicting": c.conflicting,
                        "evidence": [f"{e.file}:{e.line}" if e.file else e.ref for e in c.evidence][:6],
                    }
                    for c in cls.capabilities
                ],
                "metadata_only_claims": list(cls.metadata_only),
                "classifier_notes": list(cls.second_opinion_notes),
                "metadata_source": cls.metadata_source,
                "classified_by": cls.model,
            }
        )
        if cls.reason:
            attrs["classification_reason"] = cls.reason
    return attrs


def link(
    store: GraphStore,
    inventory: Inventory,
    classified: list[ClassifiedPackage],
    findings: list[Finding],
    coverage: CoverageReport | None = None,
) -> LinkStats:
    stats = LinkStats()
    by_class = {c.key: c for c in classified}
    gaps = {f.path: f.gaps[0] for f in coverage.gap_files} if coverage is not None else {}
    pkg_ids: dict[str, str] = {}

    for pkg in inventory.packages:
        cls = by_class.get(pkg.key)
        pid = package_id(pkg.ecosystem, pkg.name)
        pkg_ids[pkg.key] = pid
        confidence = 0.95 if cls is None else (cls.confidence if cls.status in ("classified", "conflicting") else 0.9)
        store.upsert_node(
            Node(
                id=pid, type=NodeType.PACKAGE, name=pkg.display,
                evidence=_file_evidence(pkg.declared[0].source if pkg.declared else (pkg.import_files[0] if pkg.import_files else "."), "inventory"),
                confidence=confidence,
                resolved_by=ResolvedBy.MODEL if cls is not None and cls.status in ("classified", "conflicting") else ResolvedBy.STATIC,
                attrs=_package_attrs(pkg, cls),
            )
        )  # fmt: skip
        stats.packages += 1

    # One Module node per analysed source file, one `imports` edge per import of a third-party package.
    files = sorted({r.imp.file for r in inventory.imports} | {u.file for u in inventory.uses})
    for file in files:
        store.upsert_node(
            Node(
                id=module_id(file), type=NodeType.MODULE, name=file, evidence=_file_evidence(file, "inventory"),
                confidence=1.0, resolved_by=ResolvedBy.STATIC, unscanned_reason=gaps.get(file),
            )
        )  # fmt: skip
        stats.modules += 1

    seen_edges: set[tuple[str, str]] = set()
    for r in inventory.imports:
        if r.origin != "third_party" or not r.package or not r.ecosystem:
            continue
        key = f"{r.ecosystem}:{r.package}"
        if key not in pkg_ids or (r.imp.file, key) in seen_edges:
            continue
        seen_edges.add((r.imp.file, key))
        store.upsert_edge(
            Edge(
                source=module_id(r.imp.file), target=pkg_ids[key], type=EdgeType.IMPORTS,
                evidence=_evidence(r.imp.file, r.imp.start_line, r.imp.end_line, r.imp.start_byte, r.imp.end_byte, "import statement"),
                confidence=1.0 if not r.inferred else 0.6, resolved_by=ResolvedBy.STATIC,
                attrs={"specifier": r.imp.specifier, "form": r.imp.form, "type_only": r.imp.type_only,
                       "lazy": r.imp.lazy, "optional": r.imp.optional},
            )
        )  # fmt: skip
        stats.import_edges += 1

    # Function nodes: which function uses which package, and how.
    index = {(r.imp.file, r.index): f"{r.ecosystem}:{r.package}" for r in inventory.imports if r.package and r.ecosystem}
    grouped: dict[tuple[str, str, str], list[int]] = defaultdict(list)
    uses = inventory.uses
    for i, u in enumerate(uses):
        used_key = index.get((u.file, u.binding))
        if used_key and used_key in pkg_ids and u.kind != "annotation":
            grouped[(u.file, u.symbol, used_key)].append(i)
    made: set[str] = set()
    for (file, symbol, key), idxs in sorted(grouped.items()):
        first = uses[idxs[0]]
        fid = module_id(file) if symbol == "<module>" else f"{file}::{symbol}"
        if fid not in made and symbol != "<module>":
            store.upsert_node(
                Node(
                    id=fid, type=NodeType.FUNCTION, name=symbol,
                    evidence=_evidence(file, first.start_line, first.end_line, first.start_byte, first.end_byte, "first use site"),
                    confidence=1.0, resolved_by=ResolvedBy.STATIC,
                )
            )  # fmt: skip
            made.add(fid)
            stats.functions += 1
        kinds = Counter(uses[i].kind for i in idxs)
        chains = sorted({c for i in idxs if (c := uses[i].chain)})[:8]
        store.upsert_edge(
            Edge(
                source=fid, target=pkg_ids[key], type=EdgeType.INVOKES,
                evidence=_evidence(file, first.start_line, first.end_line, first.start_byte, first.end_byte, "use site"),
                confidence=0.9 if first.via == "instance" else 1.0, resolved_by=ResolvedBy.STATIC,
                attrs={"uses": len(idxs), "kinds": {str(k): v for k, v in kinds.items()}, "chains": list(chains)},
            )
        )  # fmt: skip
        stats.invoke_edges += 1

    # Attach L0 findings to the node they belong to.
    for finding in findings:
        target: str | None = None
        pkg_name = finding.attrs.get("package")
        eco = finding.attrs.get("ecosystem")
        if isinstance(pkg_name, str) and isinstance(eco, str):
            name = normalise_pypi(pkg_name) if eco.lower() in ("pypi", "python") else pkg_name
            eco_key = "pypi" if eco.lower() in ("pypi", "python") else "npm"
            target = pkg_ids.get(f"{eco_key}:{name}")
        if target is None and store.get_node(module_id(finding.evidence.file)) is not None:
            target = module_id(finding.evidence.file)
        store.upsert_finding(finding)
        if target is None:
            stats.unattached_findings += 1
            continue
        store.attach_finding(target, finding.id)
        stats.attached_findings += 1
    return stats


def mapping_summary(inventory: Inventory, classified: list[ClassifiedPackage]) -> dict[str, int]:
    states = Counter(p.state.value for p in inventory.packages)
    status = Counter(c.status for c in classified)
    return {**{f"packages_{k}": v for k, v in states.items()}, **{f"classification_{k}": v for k, v in status.items()}}


__all__ = [
    "LinkStats", "PackageState", "link", "link_config", "link_endpoints", "link_mapping", "mapping_summary",
    "module_id", "package_id",
]


def link_mapping(store: GraphStore, maps: list[FunctionMap]) -> tuple[int, int]:
    """Write the nodes and edges the model mapped inside functions. Returns (nodes, edges)."""
    nodes = edges = 0
    for m in maps:
        if not m.nodes:
            continue
        container = module_id(m.file) if m.symbol == "<module>" else m.function_id
        if store.get_node(container) is None:
            first = m.nodes[0].evidence
            store.upsert_node(
                Node(
                    id=container, type=NodeType.MODULE if m.symbol == "<module>" else NodeType.FUNCTION,
                    name=m.symbol if m.symbol != "<module>" else m.file,
                    evidence=_evidence(m.file, first.start_line, first.end_line, first.start_byte, first.end_byte, "mapped function"),
                    confidence=1.0, resolved_by=ResolvedBy.STATIC,
                )
            )  # fmt: skip
        for node in m.nodes:
            ev = _evidence(m.file, node.evidence.start_line, node.evidence.end_line, node.evidence.start_byte, node.evidence.end_byte, "model:map-function")
            attrs: dict[str, Any] = {**node.attributes, "function": m.function_id, "anchored_to": list(node.anchored_to)}
            store.upsert_node(
                Node(id=node.id, type=node.type, name=node.label, evidence=ev, confidence=node.confidence,
                     resolved_by=ResolvedBy.MODEL, attrs=attrs)  # fmt: skip
            )
            store.upsert_edge(
                Edge(source=container, target=node.id, type=EdgeType.INVOKES, evidence=ev,
                     confidence=node.confidence, resolved_by=ResolvedBy.MODEL)  # fmt: skip
            )
            nodes += 1
            edges += 1
        for edge in m.edges:
            ev = _evidence(m.file, edge.evidence.start_line, edge.evidence.end_line, edge.evidence.start_byte, edge.evidence.end_byte, "model:map-function")
            store.upsert_edge(
                Edge(source=edge.source, target=edge.target, type=edge.type, evidence=ev,
                     confidence=edge.confidence, resolved_by=ResolvedBy.MODEL)  # fmt: skip
            )
            edges += 1
    return nodes, edges


def link_config(store: GraphStore, cfg: ConfigIngest) -> dict[str, int]:
    """Nodes and edges for env vars, MCP servers, harness files, containers, workflows, deploy targets."""
    counts: dict[str, int] = defaultdict(int)

    def put(node_id: str, ntype: NodeType, name: str, file: str, attrs: dict[str, Any], line: int = 1) -> None:
        store.upsert_node(
            Node(id=node_id, type=ntype, name=name, evidence=Evidence(
                    file=file, start_line=line, end_line=line, span=_FILE_LEVEL, extraction_method="config"),
                 confidence=1.0, resolved_by=ResolvedBy.STATIC, attrs=attrs)  # fmt: skip
        )
        counts[ntype.value] += 1

    def edge(source: str, target: str, etype: EdgeType, file: str, line: int = 1) -> None:
        store.upsert_edge(
            Edge(source=source, target=target, type=etype, confidence=1.0, resolved_by=ResolvedBy.STATIC,
                 evidence=Evidence(file=file, start_line=line, end_line=line, span=_FILE_LEVEL, extraction_method="config"))  # fmt: skip
        )

    def credential(name: str, file: str, line: int = 1, **attrs: Any) -> str:
        cid = f"env:{name}"
        if store.get_node(cid) is None:
            put(cid, NodeType.CREDENTIAL, name, file, {"kind": "env_var", **attrs}, line)
        return cid

    for var in cfg.env_vars:
        file = var.first_read_file or (var.defined_in[0] if var.defined_in else ".")
        cid = f"env:{var.name}"
        put(cid, NodeType.CREDENTIAL, var.name, file,
            {"kind": "env_var", "secret_like": var.secret_like, "read_in": var.read_in[:20], "defined_in": var.defined_in},
            var.first_read_line)  # fmt: skip
        for reader in var.read_in:
            if store.get_node(module_id(reader)) is not None:
                edge(module_id(reader), cid, EdgeType.READS_FROM, reader, var.first_read_line if reader == var.first_read_file else 1)

    mcp_files: dict[str, str] = {}
    for srv in cfg.mcp_servers:
        sid = f"{srv.file}::mcp:{srv.name}"
        put(sid, NodeType.MCP_SERVER, srv.name, srv.file, {
            "transport": srv.transport, "command": srv.command, "arg_count": srv.arg_count, "url_host": srv.url_host,
            "env_names": srv.env_names, "header_names": srv.header_names, "unpinned_package": srv.unpinned_package})  # fmt: skip
        mcp_files[srv.file] = f"{srv.file}::<config>"
        for env in srv.env_names:
            edge(sid, credential(env, srv.file, secret_like=True), EdgeType.READS_FROM, srv.file)
    for hf in cfg.harness:
        hid = f"{hf.file}::<config>"
        put(hid, NodeType.HARNESS_CONFIG, hf.file, hf.file, {
            "kind": hf.kind, "size": hf.size, "sha256": hf.sha256, "hooks": hf.hooks, "allow_rules": hf.allow_rules,
            "deny_rules": hf.deny_rules, "mentions_mcp": hf.mentions_mcp})  # fmt: skip
    for file, hid in mcp_files.items():
        if store.get_node(hid) is None:
            put(hid, NodeType.HARNESS_CONFIG, file, file, {"kind": "mcp_config"})
        for srv in cfg.mcp_servers:
            if srv.file == file:
                edge(hid, f"{file}::mcp:{srv.name}", EdgeType.INVOKES, file)
    for svc in cfg.services:
        cid = f"{svc.file}::service:{svc.name}"
        put(cid, NodeType.CONTAINER, svc.name, svc.file, {
            "image": svc.image, "build": svc.build, "ports": svc.ports, "privileged": svc.privileged,
            "network_mode": svc.network_mode, "user": svc.user, "env_names": svc.env_names,
            "mounts_docker_socket": svc.mounts_docker_socket, "host_mounts": svc.host_mounts})  # fmt: skip
        for env in svc.env_names:
            edge(cid, credential(env, svc.file), EdgeType.READS_FROM, svc.file)
    for wf in cfg.workflows:
        wid = f"{wf.file}::<workflow>"
        put(wid, NodeType.CI_WORKFLOW, wf.name, wf.file, {
            "triggers": wf.triggers, "permissions": wf.permissions, "secrets": wf.secrets,
            "third_party_actions": wf.third_party_actions, "unpinned_actions": wf.unpinned_actions})  # fmt: skip
        for secret in wf.secrets:
            sid = f"ci-secret:{secret}"
            if store.get_node(sid) is None:
                put(sid, NodeType.CREDENTIAL, secret, wf.file, {"kind": "ci_secret"})
            edge(wid, sid, EdgeType.READS_FROM, wf.file)
    for file, platform in cfg.deploy_targets:
        put(f"{file}::<deploy>", NodeType.DEPLOY_TARGET, platform, file, {"platform": platform})
    return dict(counts)


def link_endpoints(store: GraphStore, endpoints: list[EndpointDef]) -> int:
    """Endpoint nodes, each invoking the function that serves it."""
    for ep in endpoints:
        ev = _evidence(ep.file, ep.start_line, ep.end_line, ep.start_byte, ep.end_byte, "route registration")
        store.upsert_node(
            Node(id=ep.node_id, type=NodeType.ENDPOINT, name=f"{ep.method} {ep.path}", evidence=ev, confidence=1.0,
                 resolved_by=ResolvedBy.STATIC, attrs={"method": ep.method, "path": ep.path, "framework": ep.package})  # fmt: skip
        )
        handler_id = f"{ep.file}::{ep.handler}"
        if ep.handler != "<inline>":
            if store.get_node(handler_id) is None:
                store.upsert_node(
                    Node(id=handler_id, type=NodeType.HANDLER, name=ep.handler, evidence=ev, confidence=1.0, resolved_by=ResolvedBy.STATIC)
                )
            store.upsert_edge(
                Edge(source=ep.node_id, target=handler_id, type=EdgeType.INVOKES, evidence=ev, confidence=1.0, resolved_by=ResolvedBy.STATIC)
            )
    return len(endpoints)
