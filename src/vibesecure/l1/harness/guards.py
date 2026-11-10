"""What runs before a route handler: functions the framework calls first (dependencies).

No model and no list of frameworks. A repo function handed to a package call that sits in the
handler's own signature (`user = Depends(get_user)`), in a type alias the signature uses
(`AgentDep = Annotated[Agent, Depends(get_agent)]`), or in the constructor of the router the route
is registered on (`APIRouter(dependencies=[Depends(require_key)])`) is something the framework
runs for that route. Each becomes a `guarded_by` edge from the handler. Whether a dependency
really checks who is calling is for the L2 check to decide; the map records that it is there.
"""

from dataclasses import dataclass, field

from tree_sitter import Node as TsNode

from vibesecure.l1.endpoints import EndpointDef
from vibesecure.l1.resolve.callgraph import CodeGraph, ExternalCall
from vibesecure.schema.evidence import Evidence, ResolvedBy, SyntaxSpan
from vibesecure.schema.graph import Edge, EdgeType


@dataclass
class GuardResult:
    edges: list[Edge] = field(default_factory=list)
    routes_with_dependencies: int = 0


def _handed(cg: CodeGraph, file: str, start: int, end: int) -> list[ExternalCall]:
    # Only this file's handing calls are looked at (an index), not every library call in the repo: this runs once per
    # parameter, store and route, so a scan over all calls each time grows with the square of the repo.
    return [x for x in cg.handing_calls_by_file.get(file, ()) if start <= x.start_byte and x.end_byte <= end]


def handed_aliases(cg: CodeGraph) -> set[str]:
    """Module-level names whose value hands a repo function to a library call (`AgentDep = Annotated[A, Depends(f)]`).
    The same for every handler, so it is worked out once per graph."""
    cached: set[str] | None = cg.__dict__.get("_handed_aliases")
    if cached is None:
        cached = {
            s.target_name for fs in cg.structures.values() for s in fs.stores
            if s.target_kind == "name" and s.scope.endswith("::<module>") and _handed(cg, s.file, s.value.start_byte, s.value.end_byte)
        }  # fmt: skip
        cg.__dict__["_handed_aliases"] = cached
    return cached


def _function_node(cg: CodeGraph, fn: str) -> TsNode | None:
    d = cg.definitions.get(fn)
    pf = cg.parsed.get(d.file) if d is not None else None
    if d is None or pf is None:
        return None
    node: TsNode | None = pf.root.descendant_for_byte_range(d.start_byte, d.end_byte)
    while node is not None and node.type != "function_definition":
        node = node.parent
    return node


def _identifiers(node: TsNode, pf_text: bytes) -> set[str]:
    out: set[str] = set()
    stack = [node]
    while stack:
        n = stack.pop()
        if n.type == "identifier":
            out.add(pf_text[n.start_byte : n.end_byte].decode("utf-8", errors="replace"))
        stack.extend(n.children)
    return out


def build_guards(cg: CodeGraph, endpoints: list[EndpointDef]) -> GuardResult:
    res = GuardResult()
    module_stores: dict[str, list[tuple[str, int, int]]] = {}  # alias or router name -> value spans
    for fs in cg.structures.values():
        for s in fs.stores:
            if s.target_kind == "name" and s.scope.endswith("::<module>"):
                module_stores.setdefault(s.target_name, []).append((s.file, s.value.start_byte, s.value.end_byte))
    seen: set[tuple[str, str]] = set()
    for ep in endpoints:
        handler = f"{ep.file}::{ep.handler}"
        fn_node = _function_node(cg, handler)
        pf = cg.parsed.get(ep.file)
        if fn_node is None or pf is None:
            continue
        found: list[tuple[ExternalCall, str]] = []
        params = fn_node.child_by_field_name("parameters")
        if params is not None:
            found += [(x, "signature") for x in _handed(cg, ep.file, params.start_byte, params.end_byte)]
            for name in _identifiers(params, pf.source):
                for file, start, end in module_stores.get(name, ()):
                    found += [(x, f"alias {name}") for x in _handed(cg, file, start, end)]
        call = pf.root.descendant_for_byte_range(ep.start_byte, ep.end_byte)
        fn = call.child_by_field_name("function") if call is not None and call.type == "call" else None
        obj = fn.child_by_field_name("object") if fn is not None and fn.type == "attribute" else None
        if obj is not None and obj.type == "identifier":
            router = pf.text(obj)
            for file, start, end in module_stores.get(router, ()):
                if file == ep.file:
                    found += [(x, f"router {router}") for x in _handed(cg, file, start, end)]
        if found:
            res.routes_with_dependencies += 1
        for x, via in found:
            for dep in x.function_args:
                if (handler, dep) in seen or dep == handler:
                    continue
                seen.add((handler, dep))
                ev = Evidence(file=x.file, start_line=x.start_line, end_line=max(x.start_line, x.end_line),
                              span=SyntaxSpan(node_type="call", start_byte=x.start_byte, end_byte=x.end_byte),
                              extraction_method=f"route dependency ({via})")  # fmt: skip
                res.edges.append(Edge(source=handler, target=dep, type=EdgeType.GUARDED_BY, evidence=ev, confidence=0.8,
                                      resolved_by=ResolvedBy.STATIC, attrs={"via": via, "registered_with": x.symbol}))  # fmt: skip
    return res
