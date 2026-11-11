"""Stage F of L1: merge everything into the graph and attach the L0 findings.

Node ids follow the repo rule (file path plus symbol): `app/api.py::<module>` for a file,
`app/api.py::ChatService.run` for a function. A package is repo-wide rather than per file, so its id
is `pkg:<ecosystem>/<name>`.

The graph is the map's data: files, the functions and classes each defines, the packages they
import, which file imports which, routes and their handlers, the calls that do something dangerous,
configuration, and the scanners' findings on the node they belong to. Calls between the repo's own
functions are not traced (decided 2026-11-11): the reviewer reads the code instead.
"""

from collections import Counter, defaultdict
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

from vibesecure.graph.store import GraphStore
from vibesecure.l0.coverage import CoverageReport
from vibesecure.l1.components import Component, component_of, ordered_roots
from vibesecure.l1.config import ConfigIngest
from vibesecure.l1.dependencies import PackageDeps
from vibesecure.l1.endpoints import EndpointDef
from vibesecure.l1.filefacts import FileFacts
from vibesecure.l1.httpcalls import CallMatch
from vibesecure.l1.inventory import Inventory, PackageRecord
from vibesecure.l1.manifests import normalise_pypi
from vibesecure.l1.operations import OperationGraph
from vibesecure.l1.runtime_inputs import EnvInput
from vibesecure.l1.usage import UseSite
from vibesecure.schema.evidence import Evidence, ResolvedBy, SyntaxSpan
from vibesecure.schema.finding import Finding
from vibesecure.schema.graph import Edge, EdgeType, Node, NodeType

if TYPE_CHECKING:
    from vibesecure.l1.sql.read import SchemaResult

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
    classes: int = 0
    import_edges: int = 0  # file -> package
    local_import_edges: int = 0  # file -> file
    invoke_edges: int = 0  # function -> package
    attached_findings: int = 0
    unattached_findings: int = 0
    unattached: "list[Finding]" = field(default_factory=list)  # findings in files with no code node (config, lock files, IaC)

    def summary(self) -> str:
        return (
            f"{self.modules} files, {self.packages} packages, {self.functions} functions, {self.classes} classes, "
            f"{self.local_import_edges} imports between files, {self.import_edges} package imports, {self.attached_findings} findings attached"
        )


def _evidence(file: str, line: int, end_line: int, start: int, end: int, method: str) -> Evidence:
    return Evidence(
        file=file, start_line=line, end_line=max(line, end_line),
        span=SyntaxSpan(node_type="statement", start_byte=start, end_byte=end), extraction_method=method,
    )  # fmt: skip


def _file_evidence(file: str, method: str) -> Evidence:
    return Evidence(file=file, start_line=1, end_line=1, span=_FILE_LEVEL, extraction_method=method)


def _package_attrs(pkg: PackageRecord) -> dict[str, Any]:
    return {
        "ecosystem": pkg.ecosystem, "versions": list(pkg.versions), "state": pkg.state.value, "use_count": pkg.use_count,
        "use_kinds": dict(pkg.use_kinds), "declared_in": [f"{d.source} ({d.scope})" for d in pkg.declared], "undeclared": pkg.undeclared,
        "test_only": pkg.test_only, "possibly_dynamic": pkg.possibly_dynamic, "dynamic_hints": list(pkg.dynamic_hints),
    }  # fmt: skip


def innermost(facts: dict[str, FileFacts], file: str, line: int) -> str | None:
    """The id of the smallest function or class of `file` whose lines contain `line`."""
    best = None
    for d in facts[file].definitions if file in facts else ():
        if d.start_line <= line <= d.end_line and (best is None or d.end_byte - d.start_byte < best.end_byte - best.start_byte):
            best = d
    return f"{file}::{best.symbol}" if best is not None else None


def link(
    store: GraphStore,
    inventory: Inventory,
    facts: dict[str, FileFacts],
    findings: list[Finding],
    coverage: CoverageReport | None = None,
    dependencies: dict[str, PackageDeps] | None = None,
) -> LinkStats:
    with store.batch():
        return _link(store, inventory, facts, findings, coverage, dependencies or {})


def _link(store: GraphStore, inventory: Inventory, facts: dict[str, FileFacts], findings: list[Finding], coverage: CoverageReport | None,
          dependencies: dict[str, PackageDeps]) -> LinkStats:  # fmt: skip
    stats = LinkStats()
    gaps = {f.path: f.gaps[0] for f in coverage.gap_files} if coverage is not None else {}
    pkg_ids: dict[str, str] = {}
    for pkg in inventory.packages:
        pid = package_id(pkg.ecosystem, pkg.name)
        pkg_ids[pkg.key] = pid
        store.upsert_node(Node(
            id=pid, type=NodeType.PACKAGE, name=pkg.display, confidence=0.95, resolved_by=ResolvedBy.STATIC,
            evidence=_file_evidence(pkg.declared[0].source if pkg.declared else (pkg.import_files[0] if pkg.import_files else "."), "inventory"),
            attrs={**_package_attrs(pkg), **(dependencies[pkg.key].attrs() if pkg.key in dependencies else {})},
        ))  # fmt: skip
        stats.packages += 1

    # One Module node per source file, one `imports` edge per import of a third-party package.
    files = sorted({r.imp.file for r in inventory.imports} | {u.file for u in inventory.uses} | set(facts))
    for file in files:
        ff = facts.get(file)
        store.upsert_node(Node(
            id=module_id(file), type=NodeType.MODULE, name=file, evidence=_file_evidence(file, "inventory"), confidence=1.0, resolved_by=ResolvedBy.STATIC,
            unscanned_reason=gaps.get(file), attrs={"lines": ff.lines, "language": ff.language, "runs_as_script": ff.runs_as_script} if ff is not None else {},
        ))  # fmt: skip
        stats.modules += 1
    seen_edges: set[tuple[str, str]] = set()
    for r in inventory.imports:
        if r.origin != "third_party" or not r.package or not r.ecosystem:
            continue
        key = f"{r.ecosystem}:{r.package}"
        if key not in pkg_ids or (r.imp.file, key) in seen_edges:
            continue
        seen_edges.add((r.imp.file, key))
        store.upsert_edge(Edge(
            source=module_id(r.imp.file), target=pkg_ids[key], type=EdgeType.IMPORTS,
            evidence=_evidence(r.imp.file, r.imp.start_line, r.imp.end_line, r.imp.start_byte, r.imp.end_byte, "import statement"),
            confidence=1.0 if not r.inferred else 0.6, resolved_by=ResolvedBy.STATIC,
            attrs={"specifier": r.imp.specifier, "form": r.imp.form, "type_only": r.imp.type_only, "lazy": r.imp.lazy, "optional": r.imp.optional},
        ))  # fmt: skip
        stats.import_edges += 1

    # The functions and classes each file defines, with their full extent.
    made: set[str] = set()
    for file, ff in facts.items():
        for d in ff.definitions:
            node_id = f"{file}::{d.symbol}"
            if node_id in made:
                continue  # the same name defined twice in a file (an overload, a redefinition): the first one stands
            made.add(node_id)
            store.upsert_node(Node(
                id=node_id, type=NodeType.CLASS if d.kind == "class" else NodeType.FUNCTION, name=d.symbol, confidence=1.0, resolved_by=ResolvedBy.STATIC,
                evidence=Evidence(file=file, start_line=d.start_line, end_line=d.end_line, extraction_method="definition (syntax)",
                                  span=SyntaxSpan(node_type=f"{d.kind}_definition", start_byte=d.start_byte, end_byte=d.end_byte)),
            ))  # fmt: skip
            stats.functions += d.kind == "function"
            stats.classes += d.kind == "class"

    # Which function uses which package, from the use sites.
    index = {(r.imp.file, r.index): f"{r.ecosystem}:{r.package}" for r in inventory.imports if r.package and r.ecosystem}
    grouped: dict[tuple[str, str], list[UseSite]] = defaultdict(list)
    for u in inventory.uses:
        used_key = index.get((u.file, u.binding))
        if used_key and used_key in pkg_ids and u.kind != "annotation":
            fid = module_id(u.file) if u.symbol == "<module>" else f"{u.file}::{u.symbol}"
            grouped[(fid if fid in made or fid.endswith("::<module>") else module_id(u.file), used_key)].append(u)
    for (fid, key), sites in sorted(grouped.items()):
        u0 = sites[0]
        ev = _evidence(u0.file, u0.start_line, u0.end_line, u0.start_byte, u0.end_byte, "use site")
        store.upsert_edge(Edge(
            source=fid, target=pkg_ids[key], type=EdgeType.INVOKES, evidence=ev, confidence=0.9 if u0.via == "instance" else 1.0, resolved_by=ResolvedBy.STATIC,
            attrs={"uses": len(sites), "kinds": {str(k): v for k, v in Counter(u.kind for u in sites).items()}, "chains": [*sorted({c for u in sites if (c := u.chain)})[:8]]},
        ))  # fmt: skip
        stats.invoke_edges += 1

    # Attach L0 findings to the node they belong to: the package for a dependency finding, the
    # innermost function or class for code, otherwise the file.
    for finding in findings:
        target: str | None = None
        pkg_name = finding.attrs.get("package")
        eco = finding.attrs.get("ecosystem")
        if isinstance(pkg_name, str) and isinstance(eco, str):
            name = normalise_pypi(pkg_name) if eco.lower() in ("pypi", "python") else pkg_name
            eco_key = "pypi" if eco.lower() in ("pypi", "python") else "npm"
            target = pkg_ids.get(f"{eco_key}:{name}")
            deps = dependencies.get(f"{eco_key}:{name}")
            if target is None and deps is not None:
                # A package the code never names, locked because another one needs it: its node
                # carries the chain that pulls it in, so the finding says where a fix starts.
                target = package_id(eco_key, name)
                store.upsert_node(Node(
                    id=target, type=NodeType.PACKAGE, name=name, evidence=_file_evidence(deps.lockfiles[0], "dependency tree"),
                    confidence=0.95, resolved_by=ResolvedBy.STATIC, attrs={"ecosystem": eco_key, "state": "transitive", **deps.attrs()},
                ))  # fmt: skip
                pkg_ids[f"{eco_key}:{name}"] = target
                stats.packages += 1
        if target is None:
            target = innermost(facts, finding.evidence.file, finding.evidence.start_line)
        if target is None and store.get_node(module_id(finding.evidence.file)) is not None:
            target = module_id(finding.evidence.file)
        store.upsert_finding(finding)
        if target is None:
            stats.unattached_findings += 1
            stats.unattached.append(finding)
            continue
        store.attach_finding(target, finding.id)
        stats.attached_findings += 1
    return stats


def link_local_imports(store: GraphStore, edges: dict[tuple[str, str], int]) -> int:
    """`imports` edges between the repo's own files (l1/localimports.py)."""
    made = 0
    for (source, target), count in sorted(edges.items()):
        if store.get_node(module_id(source)) is None or store.get_node(module_id(target)) is None:
            continue
        store.upsert_edge(Edge(source=module_id(source), target=module_id(target), type=EdgeType.IMPORTS, evidence=_file_evidence(source, "import statement"),
                               confidence=0.9, resolved_by=ResolvedBy.STATIC, attrs={"count": count, "local": True}))  # fmt: skip
        made += 1
    return made


def link_http_calls(store: GraphStore, matches: list[CallMatch]) -> int:
    """A file that requests a path -> the route that serves it (l1/httpcalls.py). Matched by text: a hint for a
    reader, with lower confidence, never evidence for a finding."""
    made = 0
    for m in matches:
        endpoint = f"{m.target}::endpoint:{m.method} {m.path}"
        if store.get_node(module_id(m.source)) is None or store.get_node(endpoint) is None:
            continue
        ev = Evidence(file=m.source, start_line=m.line, end_line=m.line, span=_FILE_LEVEL, extraction_method="request path matched to a route (text)")
        store.upsert_edge(Edge(source=module_id(m.source), target=endpoint, type=EdgeType.INVOKES, evidence=ev, confidence=0.6, resolved_by=ResolvedBy.STATIC,
                               attrs={"kind": "http_call", "call": m.call}))  # fmt: skip
        made += 1
    return made


def link_operations(store: GraphStore, ops: OperationGraph) -> int:
    """Nodes for labelled library calls (model calls, tools, shell, database writes, ...)."""
    for node in ops.nodes:
        store.upsert_node(node)
    for edge in ops.edges:
        store.upsert_edge(edge)
    return len(ops.nodes)


def link_schema(store: GraphStore, result: "SchemaResult") -> dict[str, int]:
    """Table and view nodes and their policies."""
    counts: dict[str, int] = defaultdict(int)
    for t in result.schema.tables.values():
        w = t.where
        ev = Evidence(file=w.file, start_line=w.line, end_line=w.line, span=SyntaxSpan(node_type="statement", start_byte=w.start_byte, end_byte=w.end_byte),
                      extraction_method="sql migration (pglast)")  # fmt: skip
        reachable = [r for r in ("anon", "authenticated") if r not in t.revoked and "public" not in t.revoked] if t.schema == "public" else []
        table_attrs: dict[str, Any] = {
            "schema": t.schema, "kind": t.kind, "columns": t.columns[:60], "rls_enabled": t.rls_enabled, "rls_forced": t.rls_forced,
            "policy_count": len(t.policies), "security_invoker": t.security_invoker, "api_roles": reachable,
            "granted": sorted(t.granted), "revoked": sorted(t.revoked),
        }  # fmt: skip
        store.upsert_node(Node(id=f"table:{t.key}", type=NodeType.TABLE, name=t.key, evidence=ev, confidence=1.0, resolved_by=ResolvedBy.STATIC, attrs=table_attrs))
        counts["tables"] += 1
        for p in t.policies.values():
            pw = p.where
            pev = Evidence(file=pw.file, start_line=pw.line, end_line=pw.line,
                           span=SyntaxSpan(node_type="statement", start_byte=pw.start_byte, end_byte=pw.end_byte), extraction_method="sql migration (pglast)")  # fmt: skip

            def describe(c: Any) -> Any:
                return None if c is None else {"always_true": c.always_true, "functions": c.functions, "columns": c.columns, "subquery": c.subquery}

            pid = f"policy:{t.key}/{p.name}"
            policy_attrs: dict[str, Any] = {
                "table": t.key, "command": p.command, "permissive": p.permissive, "roles": p.roles, "using": describe(p.using),
                "with_check": describe(p.check), "text": p.text,
                "always_true": bool((p.using and p.using.always_true) or (p.check and p.check.always_true)),
            }  # fmt: skip
            store.upsert_node(Node(id=pid, type=NodeType.POLICY, name=p.name, evidence=pev, confidence=1.0, resolved_by=ResolvedBy.STATIC, attrs=policy_attrs))
            store.upsert_edge(Edge(source=f"table:{t.key}", target=pid, type=EdgeType.GUARDED_BY, evidence=pev, confidence=1.0,
                                   resolved_by=ResolvedBy.STATIC, attrs={"command": p.command}))  # fmt: skip
            counts["policies"] += 1
    return counts


_CONFIG_NODES = (NodeType.CONTAINER, NodeType.CI_WORKFLOW, NodeType.DEPLOY_TARGET, NodeType.MCP_SERVER, NodeType.HARNESS_CONFIG)


def attach_file_findings(store: GraphStore, unattached: "list[Finding]") -> dict[str, int]:
    """A file node for every config file (it defines the containers, workflows... in it) and for
    every other file that has a finding but no code node (an .env, a Terraform file, a lock file);
    the findings L0 made there attach to it."""
    counts: dict[str, int] = defaultdict(int)
    defined: dict[str, list[str]] = defaultdict(list)
    for node_type in _CONFIG_NODES:
        for node in store.nodes(node_type):
            defined[node.evidence.file].append(node.id)
    files = set(defined) | {f.evidence.file for f in unattached}
    for file in sorted(files):
        mid = module_id(file)
        if store.get_node(mid) is None:
            store.upsert_node(Node(id=mid, type=NodeType.MODULE, name=file, evidence=_file_evidence(file, "file"), confidence=1.0,
                                   resolved_by=ResolvedBy.STATIC, attrs={"kind": "file"}))  # fmt: skip
            counts["file_nodes"] += 1
        for nid in defined.get(file, ()):
            store.upsert_edge(Edge(source=mid, target=nid, type=EdgeType.INVOKES, evidence=_file_evidence(file, "file"), confidence=1.0,
                                   resolved_by=ResolvedBy.STATIC, attrs={"role": "defines"}))  # fmt: skip
    for finding in unattached:
        store.attach_finding(module_id(finding.evidence.file), finding.id)
        counts["attached"] += 1
    return dict(counts)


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
    for c in cfg.containers:
        cid = f"{c.file}::container" if c.kind == "dockerfile" else f"{c.file}::k8s:{c.name}"
        container_attrs: dict[str, Any] = {
            "kind": c.kind, "workload": c.workload, "image": c.image, "image_pin": c.image_pin, "runs_as_root": c.runs_as_root, "user": c.user,
            "ports": c.ports, "env_names": c.env_names, "secret_refs": c.secret_refs, "baked_secrets": c.baked_secrets, "privileged": c.privileged,
            "allow_privilege_escalation": c.allow_privilege_escalation, "read_only_root_filesystem": c.read_only_root_filesystem,
            "host_network": c.host_network, "host_mounts": c.host_mounts, "exposure": c.exposure, "flags": c.flags,
        }  # fmt: skip
        put(cid, NodeType.CONTAINER, c.name, c.file, container_attrs, c.line)
        for env in c.env_names:
            edge(cid, credential(env, c.file, secret_like=bool(env in c.baked_secrets)), EdgeType.READS_FROM, c.file, c.line)
        for ref in c.secret_refs:
            sid = f"k8s-secret:{c.namespace or 'default'}/{ref}"
            if store.get_node(sid) is None:
                put(sid, NodeType.CREDENTIAL, ref, c.file, {"kind": "k8s_secret", "defined_in_repo": False})
            edge(cid, sid, EdgeType.READS_FROM, c.file, c.line)
    for ks in cfg.k8s_secrets:
        put(f"k8s-secret:{ks.namespace}/{ks.name}", NodeType.CREDENTIAL, ks.name, ks.file,
            {"kind": "k8s_secret", "keys": ks.keys, "values_committed": ks.values_committed, "defined_in_repo": True})  # fmt: skip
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
            Node(id=ep.node_id, type=NodeType.ENDPOINT, name=f"{ep.method} {ep.path}", evidence=ev,
                 confidence=0.9, resolved_by=ResolvedBy.STATIC,
                 attrs={"method": ep.method, "path": ep.path, "framework": ep.package,
                        "full_path": (ep.mounted_at or "") + ep.path,
                        "convention": ep.convention})  # fmt: skip
        )
        handler_id = ep.handler_id or f"{ep.file}::{ep.handler}"
        if ep.handler_id is not None or ep.handler != "<inline>":
            existing = store.get_node(handler_id)
            if existing is None:
                store.upsert_node(
                    Node(id=handler_id, type=NodeType.HANDLER, name=ep.handler, evidence=ev, confidence=1.0, resolved_by=ResolvedBy.STATIC)
                )
            elif existing.type == NodeType.FUNCTION:
                # the function's own node: same node, now known to serve a route
                store.upsert_node(existing.model_copy(update={"type": NodeType.HANDLER}))
            store.upsert_edge(
                Edge(source=ep.node_id, target=handler_id, type=EdgeType.INVOKES, evidence=ev, confidence=1.0, resolved_by=ResolvedBy.STATIC)
            )
    return len(endpoints)


def _component_attrs(c: Component) -> dict[str, Any]:
    return {"root": c.root, "kind": c.kind, "name": c.name, "manifests": c.manifests, "languages": c.languages, "files": c.files}


def link_components(store: GraphStore, components: list[Component]) -> int:
    """One node per component, and the `component` attribute on every node with a file."""
    for c in components:
        store.upsert_node(Node(
            id=c.id, type=NodeType.COMPONENT, name=c.name or c.root, evidence=_file_evidence(c.manifests[0] if c.manifests else ".", "components"),
            confidence=1.0, resolved_by=ResolvedBy.STATIC,
            attrs=_component_attrs(c),
        ))  # fmt: skip
    roots = ordered_roots(components)
    updated = 0
    for node in list(store.nodes()):
        if node.type == NodeType.COMPONENT:
            continue
        comp = component_of(node.evidence.file, roots)
        if node.attrs.get("component") != comp:
            store.upsert_node(node.model_copy(update={"attrs": {**node.attrs, "component": comp}}))
            updated += 1
    return updated


def link_runtime_inputs(store: GraphStore, inputs: list[EnvInput], facts: dict[str, FileFacts]) -> int:
    """One RuntimeInput node per environment variable, a `reads_input` edge from each function (or
    file) that reads it. Edge attributes say what that read does when the value is missing."""
    edges = 0
    for inp in inputs:
        first = inp.reads[0]
        nid = f"input:env:{inp.name}"
        store.upsert_node(Node(
            id=nid, type=NodeType.RUNTIME_INPUT, name=inp.name, confidence=0.95, resolved_by=ResolvedBy.STATIC, attrs=dict(inp.attrs()),
            evidence=Evidence(file=first.file, start_line=first.start_line, end_line=first.end_line, extraction_method="runtime inputs",
                              span=SyntaxSpan(node_type="env_read", start_byte=first.start_byte, end_byte=first.end_byte)),
        ))  # fmt: skip
        seen: set[str] = set()
        for r in inp.reads:
            source = innermost(facts, r.file, r.start_line) or module_id(r.file)
            if source in seen or store.get_node(source) is None:
                continue
            seen.add(source)
            store.upsert_edge(Edge(
                source=source, target=nid, type=EdgeType.READS_INPUT, confidence=0.95, resolved_by=ResolvedBy.STATIC,
                evidence=Evidence(file=r.file, start_line=r.start_line, end_line=r.end_line, extraction_method="runtime inputs",
                                  span=SyntaxSpan(node_type="env_read", start_byte=r.start_byte, end_byte=r.end_byte)),
                attrs={"how": r.how, "when_missing": r.when_missing, "default": r.default, "asserted": r.asserted, "at_startup": r.at_startup},
            ))  # fmt: skip
            edges += 1
    return edges
