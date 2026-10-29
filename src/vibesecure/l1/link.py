"""Stage F of L1: merge everything into the graph and attach the L0 findings.

Node ids follow the repo rule (file path plus symbol): `app/api.py::<module>` for a file,
`app/api.py::ChatService.run` for a function. A package is repo-wide rather than per file, so its id
is `pkg:<ecosystem>/<name>`.
"""

from collections import Counter, defaultdict
from dataclasses import dataclass, field

from typing import TYPE_CHECKING, Any

from vibesecure.graph.store import GraphStore
from vibesecure.l0.coverage import CoverageReport
from vibesecure.l1.classify import ClassifiedPackage
from vibesecure.l1.inventory import Inventory, PackageRecord, PackageState
from vibesecure.l1.config import ConfigIngest
from vibesecure.l1.endpoints import EndpointDef
from vibesecure.l1.components import Component, component_of, ordered_roots
from vibesecure.l1.dependencies import PackageDeps
from vibesecure.l1.runtime_inputs import EnvInput
from vibesecure.l1.manifests import normalise_pypi
from vibesecure.l1.operations import OperationGraph

if TYPE_CHECKING:
    from vibesecure.l1.entrypoints import EntryResult
    from vibesecure.l1.harness import HarnessResult, StoreAccess
    from vibesecure.l1.sql.read import SchemaResult
    from vibesecure.l1.sides import SideResult
from vibesecure.l1.cli_inputs import CliFlag, CliInputs
from vibesecure.l1.intent import FunctionIntent
from vibesecure.l1.launch import LaunchPoint
from vibesecure.l1.resolve import CallEdge, CodeGraph, ExternalCall
from vibesecure.l1.resolve.controlflow import build_cfg, failure_summary, find_function, function_facts
from vibesecure.l1.resolve.structure import Definition
from vibesecure.l1.usage import UseSite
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
    classes: int = 0
    import_edges: int = 0
    invoke_edges: int = 0  # function -> package
    call_edges: int = 0  # function -> function
    attached_findings: int = 0
    unattached_findings: int = 0
    unattached: "list[Finding]" = field(default_factory=list)  # findings in files with no code node (config, lock files, IaC)

    def summary(self) -> str:
        return (
            f"{self.modules} modules, {self.packages} packages, {self.functions} functions, {self.classes} classes, "
            f"{self.call_edges} call edges, {self.import_edges} import edges, {self.invoke_edges} package-use edges, "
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


def _control_flow(code_graph: CodeGraph, d: Definition) -> tuple[dict[str, int] | None, dict[str, Any] | None]:
    """(counts of branches, loops, early exits and handlers; how it behaves when it fails), or
    (None, None) when the function's own syntax node is not found exactly or it is too large to model."""
    pf = code_graph.parsed.get(d.file)
    fn = find_function(pf, d.start_byte, d.end_byte) if pf is not None and d.kind == "function" else None
    cfg = build_cfg(pf, fn) if pf is not None and fn is not None else None
    if cfg is None:
        return None, None
    return function_facts(cfg), dict(failure_summary(cfg))


def _definition_node(d: Definition, control_flow: dict[str, int] | None = None, failure: dict[str, Any] | None = None, unresolved: list[dict[str, Any]] | None = None) -> Node:
    span = SyntaxSpan(node_type="class_definition" if d.kind == "class" else "function_definition",
                      start_byte=d.start_byte, end_byte=d.end_byte)  # fmt: skip
    attrs: dict[str, Any] = {"qualname": d.qualname}
    if d.kind == "function":
        attrs["method"] = d.is_method
        attrs["params"] = [p.name for p in d.params]
    if control_flow is not None:
        attrs["control_flow"] = dict(control_flow)
    if failure is not None:
        attrs["failure_behaviour"] = failure
    if unresolved:
        attrs["unresolved_calls"] = unresolved  # calls in this function the resolver could not place: what a path through it cannot see
    if d.decorators:
        attrs["decorators"] = list(d.decorators)
    if d.bases:
        attrs["bases"] = list(d.bases)
    return Node(
        id=d.id, type=NodeType.CLASS if d.kind == "class" else NodeType.FUNCTION, name=d.qualname,
        evidence=Evidence(file=d.file, start_line=d.start_line, end_line=d.end_line, span=span, extraction_method="definition"),
        confidence=1.0, resolved_by=ResolvedBy.STATIC, attrs=attrs,
    )  # fmt: skip


def _innermost(code_graph: CodeGraph | None, file: str, line: int) -> str | None:
    """The smallest function or class whose lines contain `line`."""
    if code_graph is None:
        return None
    best: Definition | None = None
    for d in code_graph.by_file.get(file, ()):
        if d.kind != "module" and d.start_line <= line <= d.end_line:
            if best is None or d.end_byte - d.start_byte < best.end_byte - best.start_byte:
                best = d
    return best.id if best is not None else None


def link(
    store: GraphStore,
    inventory: Inventory,
    classified: list[ClassifiedPackage],
    findings: list[Finding],
    coverage: CoverageReport | None = None,
    code_graph: CodeGraph | None = None,
    dependencies: dict[str, PackageDeps] | None = None,
) -> LinkStats:
    with store.batch():
        return _link(store, inventory, classified, findings, coverage, code_graph, dependencies or {})


def _link(
    store: GraphStore,
    inventory: Inventory,
    classified: list[ClassifiedPackage],
    findings: list[Finding],
    coverage: CoverageReport | None,
    code_graph: CodeGraph | None,
    dependencies: dict[str, PackageDeps],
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
                attrs={**_package_attrs(pkg, cls), **(dependencies[pkg.key].attrs() if pkg.key in dependencies else {})},
            )
        )  # fmt: skip
        stats.packages += 1

    # One Module node per analysed source file, one `imports` edge per import of a third-party package.
    files = sorted(
        {r.imp.file for r in inventory.imports} | {u.file for u in inventory.uses}
        | ({d.file for d in code_graph.definitions.values()} if code_graph is not None else set())
    )  # fmt: skip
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

    # Functions and classes the call graph found, with their full extent.
    made: set[str] = set()
    unresolved_by_caller: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for miss in code_graph.unresolved if code_graph is not None else ():
        if len(unresolved_by_caller[miss.site.caller]) < 10:
            unresolved_by_caller[miss.site.caller].append({"line": miss.site.start_line, "callee": miss.site.callee.text[:60], "reason": miss.reason[:80]})
    if code_graph is not None:
        for d in code_graph.definitions.values():
            if d.kind != "module":
                store.upsert_node(_definition_node(d, *_control_flow(code_graph, d), unresolved_by_caller.get(d.id)))
                made.add(d.id)
                stats.functions += d.kind == "function"
                stats.classes += d.kind == "class"

    # Which function uses which package: use sites from the inventory, merged with the call
    # graph's attributed package calls (the exact symbol called, through types).
    index = {(r.imp.file, r.index): f"{r.ecosystem}:{r.package}" for r in inventory.imports if r.package and r.ecosystem}
    grouped: dict[tuple[str, str], list[UseSite]] = defaultdict(list)
    for u in inventory.uses:
        used_key = index.get((u.file, u.binding))
        if used_key and used_key in pkg_ids and u.kind != "annotation":
            fid = module_id(u.file) if u.symbol == "<module>" else f"{u.file}::{u.symbol}"
            grouped[(fid, used_key)].append(u)
    calls: dict[tuple[str, str], list[ExternalCall]] = defaultdict(list)
    for x in code_graph.externals if code_graph is not None else ():
        if x.package in pkg_ids:
            calls[(x.caller, x.package)].append(x)
    for fid, key in sorted(set(grouped) | set(calls)):
        sites, ext = grouped.get((fid, key), []), calls.get((fid, key), [])
        attrs: dict[str, Any] = {}
        if sites:
            attrs["uses"] = len(sites)
            attrs["kinds"] = {str(k): v for k, v in Counter(u.kind for u in sites).items()}
            attrs["chains"] = sorted({c for u in sites if (c := u.chain)})[:8]
        if ext:
            attrs["calls"] = len(ext)
            attrs["symbols"] = sorted({x.symbol for x in ext})[:20]
            attrs["resolved_by"] = sorted({x.method for x in ext})
            attrs["derived"] = any(x.derived for x in ext)
            handed = sorted({f for x in ext for f in x.function_args})
            if handed:
                attrs["functions_given"] = handed[:20]
        if ext:
            first = min(ext, key=lambda x: x.start_byte)
            ev = _evidence(first.file, first.start_line, first.end_line, first.start_byte, first.end_byte, f"package call ({first.method})")
            confidence = 0.95 if any(x.method == "types" and not x.derived for x in ext) else 0.9
        else:
            u0 = sites[0]
            ev = _evidence(u0.file, u0.start_line, u0.end_line, u0.start_byte, u0.end_byte, "use site")
            confidence = 0.9 if u0.via == "instance" else 1.0
        if fid not in made and not fid.endswith("::<module>"):
            store.upsert_node(
                Node(id=fid, type=NodeType.FUNCTION, name=fid.split("::", 1)[1], evidence=ev, confidence=1.0,
                     resolved_by=ResolvedBy.STATIC)  # fmt: skip
            )
            made.add(fid)
            stats.functions += 1
        store.upsert_edge(
            Edge(source=fid, target=pkg_ids[key], type=EdgeType.INVOKES, evidence=ev, confidence=confidence,
                 resolved_by=ResolvedBy.STATIC, attrs=attrs)  # fmt: skip
        )
        stats.invoke_edges += 1

    # Calls between the repo's own functions.
    if code_graph is not None:
        stats.call_edges = _link_calls(store, code_graph)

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
            target = _innermost(code_graph, finding.evidence.file, finding.evidence.start_line)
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


def _link_calls(store: GraphStore, code_graph: CodeGraph) -> int:
    """One `invokes` edge per caller and callee, however many call sites; the strongest site wins."""
    grouped: dict[tuple[str, str], list[CallEdge]] = defaultdict(list)
    for e in code_graph.edges:
        grouped[(e.caller, e.callee)].append(e)
    for (caller, callee), sites in sorted(grouped.items()):
        best = max(sites, key=lambda e: (e.confidence, -e.start_byte))
        attrs: dict[str, Any] = {
            "call_kinds": sorted({e.kind for e in sites}), "resolved_by": sorted({e.method for e in sites}),
            "sites": len(sites), "lines": sorted({e.start_line for e in sites})[:10],
        }  # fmt: skip
        store.upsert_edge(
            Edge(
                source=caller, target=callee, type=EdgeType.INVOKES,
                evidence=_evidence(best.file, best.start_line, best.end_line, best.start_byte, best.end_byte, f"call graph ({best.method})"),
                confidence=best.confidence, resolved_by=ResolvedBy.STATIC, attrs=attrs,
            )
        )  # fmt: skip
    return len(grouped)


def mapping_summary(inventory: Inventory, classified: list[ClassifiedPackage]) -> dict[str, int]:
    states = Counter(p.state.value for p in inventory.packages)
    status = Counter(c.status for c in classified)
    return {**{f"packages_{k}": v for k, v in states.items()}, **{f"classification_{k}": v for k, v in status.items()}}


__all__ = [
    "LinkStats", "PackageState", "link", "attach_file_findings", "link_components", "link_runtime_inputs", "link_config", "link_endpoints", "link_entrypoints", "link_harness", "link_operations", "link_schema", "link_sides", "mapping_summary",
    "module_id", "package_id",
]


def link_entrypoints(store: GraphStore, entry: "EntryResult") -> int:
    """Middleware nodes and the guarded_by edges from route handlers to what runs before them."""
    for node in entry.nodes:
        store.upsert_node(node)
    for edge in entry.guards:
        store.upsert_edge(edge)
    return len(entry.guards)


# Nodes that stand for code: they take the side of the file they are in. Packages, credentials and
# config nodes are not code in a file.
_CODE_NODES = frozenset({
    NodeType.MODULE, NodeType.FUNCTION, NodeType.CLASS, NodeType.HANDLER, NodeType.MIDDLEWARE, NodeType.ENDPOINT,
    NodeType.OPERATION, NodeType.SOURCE, NodeType.LLM_CALL, NodeType.TOOL, NodeType.PROMPT, NodeType.MEMORY, NodeType.AGENT,
    NodeType.CONTROL_LOOP, NodeType.APPROVAL_GATE, NodeType.VECTOR_STORE, NodeType.CONTEXT_ASSEMBLY,
})  # fmt: skip


def link_sides(store: GraphStore, sides: "SideResult", cfg: ConfigIngest) -> int:
    """`side` (browser, server, both) on code nodes in TS/JS files, and browser exposure on env vars."""
    changed = 0
    for node in list(store.nodes()):
        if node.type in _CODE_NODES:
            fs = sides.files.get(node.evidence.file)
            if fs is None:
                continue
            reason = fs.browser_reason if fs.side != "server" else fs.server_reason
            store.upsert_node(node.model_copy(update={"attrs": {**node.attrs, "side": fs.side, "side_reason": reason}}))
            changed += 1
    for var in cfg.env_vars:
        cred = store.get_node(f"env:{var.name}")
        if cred is not None:
            store.upsert_node(cred.model_copy(update={"attrs": {**cred.attrs, **sides.env_attrs(var)}}))
    return changed


def link_harness(store: GraphStore, harness: "HarnessResult") -> int:
    """Agent loops, tools, gates, prompts, memory and route dependencies."""
    for node in harness.nodes:
        store.upsert_node(node)
    for edge in harness.edges:
        store.upsert_edge(edge)
    for node_id, attrs in sorted(harness.attr_updates.items()):  # facts about nodes other stages made (handlers, operations, memory)
        existing = store.get_node(node_id)
        if existing is not None:
            store.upsert_node(existing.model_copy(update={"attrs": {**existing.attrs, **attrs}}))
    return len(harness.nodes)


def link_operations(store: GraphStore, ops: OperationGraph) -> int:
    """Nodes for labelled library calls (model calls, tools, shell, database writes, ...)."""
    for node in ops.nodes:
        store.upsert_node(node)
    for edge in ops.edges:
        store.upsert_edge(edge)
    return len(ops.nodes)


def link_schema(store: GraphStore, result: "SchemaResult", access: "list[StoreAccess]") -> dict[str, int]:
    """Table and view nodes, their policies, and the code that queries each table."""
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
    for a in access:
        for name in a.names:
            table = result.schema.find(name)
            if table is None:
                continue
            node = store.get_node(a.node_id)
            if node is None:
                continue
            kind = EdgeType.WRITES_TO if a.operation in ("db_write", "vector_write") else EdgeType.READS_FROM
            store.upsert_edge(Edge(source=a.node_id, target=f"table:{table.key}", type=kind, evidence=node.evidence, confidence=0.9,
                                   resolved_by=ResolvedBy.STATIC, attrs={"operation": a.operation, "table": table.key}))  # fmt: skip
            counts["access"] += 1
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
                 confidence=1.0 if ep.confirmed else 0.85, resolved_by=ResolvedBy.STATIC,
                 attrs={"method": ep.method, "path": ep.path, "framework": ep.package,
                        "framework_classified": ep.confirmed, "full_path": (ep.mounted_at or "") + ep.path,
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
                # the call graph's function node: same node, now known to serve a route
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


def link_test_intent(store: GraphStore, intent: "dict[str, FunctionIntent]") -> int:
    """Put what the repo's tests expect of a function on its node. Tests themselves are not nodes."""
    marked = 0
    for function, found in sorted(intent.items()):
        node = store.get_node(function)
        if node is None:
            continue
        store.upsert_node(node.model_copy(update={"attrs": {**node.attrs, "test_intent": found.attrs()}}))
        marked += 1
    return marked


def link_launch_points(store: GraphStore, points: "list[LaunchPoint]") -> int:
    """Mark each function that something outside the repo's own code starts, with how we know."""
    by_function: dict[str, list[LaunchPoint]] = defaultdict(list)
    for p in points:
        by_function[p.function].append(p)
    marked = 0
    for function, group in sorted(by_function.items()):
        node = store.get_node(module_id(function.split("::", 1)[0]) if function.endswith("::<module>") else function)
        if node is None:
            continue
        entries = [{"kind": p.kind, "via": p.via, "file": p.file, "line": p.line, "confidence": p.confidence} for p in group]
        store.upsert_node(node.model_copy(update={"attrs": {**node.attrs, "entry_points": entries}}))
        marked += 1
    return marked


def link_cli_inputs(store: GraphStore, cli: "CliInputs") -> int:
    """One RuntimeInput node per command-line flag, read where the arguments are parsed."""
    merged: dict[str, list[CliFlag]] = defaultdict(list)
    for flag in cli.flags:
        merged[flag.name].append(flag)
    edges = 0
    for name, flags in sorted(merged.items()):
        first = flags[0]
        nid = f"input:cli:{name}"
        attrs: dict[str, Any] = {
                "kind": "cli_flag", "positional": first.positional, "required": any(f.required for f in flags),
                "has_default": any(f.has_default for f in flags), "takes_value": any(f.takes_value for f in flags),
                "type": first.type_text, "has_choices": any(f.has_choices for f in flags), "aliases": sorted({n for f in flags for n in f.names}),
                "secret_like": any(f.secret_like for f in flags), "files": sorted({f.file for f in flags})[:10],
        }  # fmt: skip
        store.upsert_node(Node(
            id=nid, type=NodeType.RUNTIME_INPUT, name=name, confidence=0.95, resolved_by=ResolvedBy.STATIC, attrs=attrs,
            evidence=Evidence(file=first.file, start_line=first.line, end_line=first.line, extraction_method="argparse declaration",
                              span=SyntaxSpan(node_type="call", start_byte=first.start_byte, end_byte=first.end_byte)),
        ))  # fmt: skip
        readers: dict[str, tuple[str, int, int, int]] = {}  # function -> (file, line, start, end) of its parse_args call
        for f in flags:
            for call in cli.parsers.get(f.file, ()):
                readers.setdefault(call.caller, (call.file, call.start_line, call.start_byte, call.end_byte))
            if not cli.parsers.get(f.file):
                readers.setdefault(f.function, (f.file, f.line, f.start_byte, f.end_byte))  # no parse call seen: where it is declared
        for function, (file, line, start, end) in sorted(readers.items()):
            source = module_id(file) if function.endswith("::<module>") else function
            if store.get_node(source) is None:
                continue
            store.upsert_edge(Edge(
                source=source, target=nid, type=EdgeType.READS_INPUT, confidence=0.9, resolved_by=ResolvedBy.STATIC,
                evidence=Evidence(file=file, start_line=line, end_line=line, extraction_method="argparse parse_args",
                                  span=SyntaxSpan(node_type="call", start_byte=start, end_byte=end)),
                attrs={"how": "argparse parse_args", "required": any(f.required for f in flags)},
            ))  # fmt: skip
            edges += 1
    return edges


def link_runtime_inputs(store: GraphStore, inputs: list[EnvInput], code_graph: CodeGraph | None) -> int:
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
            source = _innermost(code_graph, r.file, r.start_line) or module_id(r.file)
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

