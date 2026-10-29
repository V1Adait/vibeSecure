"""Concurrency: what starts what, and the state that functions share.

Spawns. A call labelled `spawn_task` (a thread, a task, a pool job, a process) gets a `spawns` edge
to each repo function it starts: the functions handed to it (`Thread(target=work)`,
`executor.submit(work, 1)`) and the coroutines made in its arguments (`create_task(work(2))`,
`gather(a(), b())`). A call that names nothing (`thread.start()`, whose target was named where the
thread was built) gets no edge.

Shared state. A module variable, or a class attribute, that a function writes is state every
caller of that function shares. Each such variable becomes a `SharedState` node and each writing
function gets a `writes_to` edge to it. Three kinds of write count: rebinding the name (`global
COUNT; COUNT += 1`), assigning into it (`CACHE[k] = v`, `CACHE.field = v`), and calling a method
that changes a container (`CACHE.update(...)`, `items.push(x)`). A method call counts only when the
variable was built as a container (a list, dict, set, map or deque), because `client.add(x)` on
some object is not a write to it.

What the graph records, and what it leaves to the checks:
- `concurrent`: some writer is reachable from a request handler or from a spawned function, so two
  runs of it can overlap. It says "can", not "does": an async server runs handlers one at a time
  between awaits, a threaded one in parallel, and nothing here knows which.
- `locked` (Python): the write sits inside a `with` on a lock the code created with a labelled lock
  call. A lock held by a decorator or a library call is not seen. JavaScript has no `with` lock
  statement, so `locked` is not set there.
Instance attributes (`self.count = 1`) are per object and are not shared state.
"""

import re
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Any

import networkx as nx

from vibesecure.l1.endpoints import EndpointDef
from vibesecure.l1.operations import OperationGraph
from vibesecure.l1.parse import JS_FAMILY, ParsedFile, ancestors
from vibesecure.l1.resolve.controlflow import JS_FUNCTIONS, find_function
from vibesecure.l1.resolve.callgraph import CodeGraph, ExternalCall
from vibesecure.l1.resolve.structure import CallSite, Definition, Store
from vibesecure.schema.evidence import Evidence, ResolvedBy, SyntaxSpan
from vibesecure.schema.graph import Edge, EdgeType, Node, NodeType

# Methods that change a list, dict, set, map, deque or array in place. Facts about the language's
# own containers, not about any library.
MUTATORS = frozenset({
    "append", "extend", "insert", "remove", "pop", "popitem", "clear", "update", "setdefault", "add",
    "discard", "sort", "reverse", "appendleft", "extendleft", "popleft", "push", "shift", "unshift",
    "splice", "fill", "set", "delete", "copyWithin",
})  # fmt: skip
CONTAINER_BUILDERS = frozenset({
    "list", "dict", "set", "defaultdict", "OrderedDict", "deque", "Counter", "bytearray", "WeakValueDictionary",
    "WeakKeyDictionary", "WeakSet", "Map", "Set", "WeakMap", "WeakSet", "Array",
})  # fmt: skip
_CONTAINER_LITERALS = frozenset({
    "list", "dictionary", "set", "array", "object", "list_comprehension", "dictionary_comprehension", "set_comprehension",
})  # fmt: skip
_VALUE_TYPES = frozenset({
    "string", "concatenated_string", "integer", "float", "number", "true", "false", "none", "null", "undefined",
    "tuple", "template_string", "lambda", "arrow_function", "function_expression",
})  # fmt: skip
_ROOT = re.compile(r"^[A-Za-z_$][\w$]*")
MAX_LISTED = 20


@dataclass
class ConcurrencyResult:
    nodes: list[Node] = field(default_factory=list)
    edges: list[Edge] = field(default_factory=list)
    spawns: int = 0
    shared_state: int = 0
    concurrent_writes: int = 0


@dataclass
class _Decl:
    id: str
    file: str
    key: str  # "COUNT", or "Registry.items" for a class attribute
    scope: str  # "module" or "class"
    mutable_type: str  # container, object or value
    store: Store


@dataclass
class _Write:
    file: str
    function: str
    decl: _Decl
    how: str
    line: int
    start_byte: int
    end_byte: int
    node_type: str
    locked: bool | None = None


def _mutable_type(value_type: str, text: str) -> str:
    if value_type in _CONTAINER_LITERALS:
        return "container"
    if value_type in ("call", "call_expression", "new_expression"):
        body = text.strip()
        if value_type == "new_expression":  # expression text has its spaces squashed out: `newMap<string,number>()`
            body = body.removeprefix("new").strip()
        head = re.split(r"[(<]", body, maxsplit=1)[0].rsplit(".", 1)[-1]
        return "container" if head in CONTAINER_BUILDERS else "object"
    return "value" if value_type in _VALUE_TYPES else "object"


def _line(pf: ParsedFile | None, byte: int) -> int:
    return pf.source.count(b"\n", 0, byte) + 1 if pf is not None else 1


def _squash(text: str) -> str:
    return "".join(text.split())


# ------------------------------------------------------------------------------------- spawns


def _spawn_edges(cg: CodeGraph, operations: OperationGraph, by_span: dict[tuple[str, int, int], ExternalCall]) -> list[Edge]:
    sites_in: dict[str, list[CallSite]] = defaultdict(list)
    for s in cg.sites:
        if not s.decorator:
            sites_in[s.file].append(s)
    edges: list[Edge] = []
    for node in operations.nodes:
        span = node.evidence.span
        if node.attrs.get("operation") != "spawn_task" or span is None or span.start_byte is None or span.end_byte is None:
            continue
        ext = by_span.get((node.evidence.file, span.start_byte, span.end_byte))
        if ext is None:
            continue
        targets: dict[str, tuple[str, float]] = {fn: ("function argument", 0.85) for fn in ext.function_args}
        for s in sites_in.get(ext.file, ()):
            inside = ext.start_byte <= s.start_byte and s.end_byte < ext.end_byte and s.caller == ext.caller
            if not inside:
                continue
            for target in cg.site_targets.get(s.key, ()):
                d = cg.definitions.get(target)
                if d is not None and d.kind == "function":
                    targets.setdefault(target, ("coroutine argument", 0.8))
        for target, (how, confidence) in sorted(targets.items()):
            edges.append(
                Edge(source=node.id, target=target, type=EdgeType.SPAWNS, evidence=node.evidence,
                     confidence=round(min(confidence, node.confidence + 0.1), 3), resolved_by=ResolvedBy.STATIC,
                     attrs={"how": ext.symbol, "via": how})  # fmt: skip
            )
    return edges


# ----------------------------------------------------------------------------- shared state


def _declarations(cg: CodeGraph) -> dict[tuple[str, str], _Decl]:
    out: dict[tuple[str, str], _Decl] = {}
    for fs in cg.structures.values():
        for s in fs.stores:
            if s.target_kind != "name":
                continue
            if s.scope == f"{fs.file}::<module>" and not s.in_class_body:
                key, scope, ident = s.target_name, "module", f"state:{fs.file}::{s.target_name}"
            elif s.in_class_body and (cls := cg.definitions.get(s.scope)) is not None and cls.kind == "class":
                key, scope, ident = f"{cls.qualname}.{s.target_name}", "class", f"state:{fs.file}::{cls.qualname}.{s.target_name}"
            else:
                continue
            out.setdefault((fs.file, key), _Decl(ident, fs.file, key, scope, _mutable_type(s.value.type, s.value.text), s))
    return out


def _lock_names(cg: CodeGraph, operations: OperationGraph) -> dict[str, set[str]]:
    """Per file, the texts a lock is stored under (`LOCK`, `self._lock`) when a labelled lock call made it."""
    made = {
        (n.evidence.file, n.evidence.span.end_byte)
        for n in operations.nodes
        if n.attrs.get("operation") == "lock" and n.evidence.span is not None and n.evidence.span.end_byte is not None
    }  # fmt: skip
    names: dict[str, set[str]] = defaultdict(set)
    for fs in cg.structures.values():
        for s in fs.stores:
            if (fs.file, s.value.end_byte) in made:
                names[fs.file].add(_squash(s.target.text))
    return names


def _under_lock(pf: ParsedFile | None, start: int, end: int, locks: set[str]) -> bool:
    """Is this span inside a `with` (or `async with`) on a lock the code made?"""
    if pf is None or not locks:
        return False
    node = pf.root.descendant_for_byte_range(start, end)
    for a in ancestors(node) if node is not None else ():
        if a.type in ("function_definition", "lambda"):
            return False
        if a.type != "with_statement":
            continue
        for clause in (c for c in a.named_children if c.type == "with_clause"):
            for item in (i for i in clause.named_children if i.type == "with_item"):
                value = item.child_by_field_name("value")
                if value is not None and value.type == "as_pattern" and value.named_children:
                    value = value.named_children[0]
                if value is not None and _squash(pf.text(value)) in locks:
                    return True
    return False


def _resolve_target(
    d: Definition, base_text: str, decls: dict[tuple[str, str], _Decl], locals_: frozenset[str],
    classes: dict[str, Definition], python: bool, container_only: bool, kind: str,
) -> _Decl | None:  # fmt: skip
    """The shared variable a write names, or None. `base_text` is the written thing without its last step."""
    squashed = _squash(base_text)
    root = _ROOT.match(squashed)
    if root is None:
        return None
    name = root.group(0)
    cls = classes.get(d.parent) if d.parent else None
    # self.items[k] = v / self.items.append(x): a class-level container reached through the instance.
    if python and name in ("self", "cls") and cls is not None:
        rest = squashed[len(name):]
        m = re.match(r"^\.([A-Za-z_]\w*)$", rest)
        if m is None:
            return None
        decl = decls.get((d.file, f"{cls.qualname}.{m.group(1)}"))
        return decl if decl is not None and (decl.mutable_type == "container" or not container_only) and kind != "attribute_assignment" else None
    if name in locals_:
        return None
    if squashed == name:  # CACHE[k] = v, CACHE.append(x), COUNT += 1
        decl = decls.get((d.file, name))
        if decl is None:
            return None
        return decl if (decl.mutable_type == "container" or not container_only) else None
    # Registry.items[k] = v: a class attribute named through the class.
    m = re.match(r"^([A-Za-z_]\w*)\.([A-Za-z_]\w*)$", squashed)
    if m is not None:
        decl = decls.get((d.file, f"{m.group(1)}.{m.group(2)}"))
        if decl is not None and (decl.mutable_type == "container" or not container_only):
            return decl
    return None


def _js_updates(pf: ParsedFile, d: Definition) -> list[tuple[str, int, int, str]]:
    """`count++`, `count += 1`, `cache.hits++` in a JavaScript function: (target text, start, end, kind).
    The structure pass records plain assignments; these are the other ways to write."""
    fn = find_function(pf, d.start_byte, d.end_byte)
    if fn is None:
        return []
    found: list[tuple[str, int, int, str]] = []
    stack = list(fn.children)
    while stack:
        n = stack.pop()
        if n.type in JS_FUNCTIONS:
            continue
        stack.extend(n.children)
        if n.type not in ("update_expression", "augmented_assignment_expression"):
            continue
        target = n.child_by_field_name("argument") or n.child_by_field_name("left")
        if target is None:
            continue
        if target.type == "identifier":
            found.append((pf.text(target), n.start_byte, n.end_byte, "name"))
        elif target.type in ("member_expression", "subscript_expression"):
            obj = target.child_by_field_name("object")
            if obj is not None:
                found.append((pf.text(obj), n.start_byte, n.end_byte, "subscript" if target.type == "subscript_expression" else "attribute"))
    return found


def _writes(cg: CodeGraph, decls: dict[tuple[str, str], _Decl], locks: dict[str, set[str]]) -> list[_Write]:
    classes = {i: d for i, d in cg.definitions.items() if d.kind == "class"}
    found: dict[tuple[str, str, str], _Write] = {}
    for fs in cg.structures.values():
        pf = cg.parsed.get(fs.file)
        python = pf is None or pf.language not in JS_FAMILY
        stores_by_scope: dict[str, list[Store]] = defaultdict(list)
        for s in fs.stores:
            stores_by_scope[s.scope].append(s)
        calls_by_caller: dict[str, list[CallSite]] = defaultdict(list)
        for c in fs.calls:
            if not c.decorator:
                calls_by_caller[c.caller].append(c)
        for d in fs.definitions:
            if d.kind != "function":
                continue
            locals_ = fs.locals.get(d.id, frozenset())

            def add(decl: _Decl, how: str, start: int, end: int, node_type: str) -> None:
                key = (d.id, decl.id, how)
                if key in found:
                    return
                locked = _under_lock(pf, start, end, locks.get(fs.file, set())) if python else None
                found[key] = _Write(fs.file, d.id, decl, how, _line(pf, start), start, end, node_type, locked)

            for s in stores_by_scope.get(d.id, ()):
                if s.in_class_body:
                    continue
                if s.target_kind == "name":
                    if s.target_name in locals_:
                        continue
                    decl = decls.get((fs.file, s.target_name))
                    if decl is not None and decl.scope == "module":
                        add(decl, "rebind", s.target.start_byte, s.target.end_byte, "statement")
                    continue
                if s.target_base is None:
                    continue
                how = "item_assignment" if s.target_kind == "subscript" else "attribute_assignment"
                decl = _resolve_target(d, s.target_base.text, decls, locals_, classes, python, False, how)
                if decl is None and s.target_kind == "attribute" and s.target_base.text.strip() in ("cls",) and d.parent in classes:
                    decl = decls.get((fs.file, f"{classes[d.parent].qualname}.{s.target_name}"))
                if decl is not None:
                    add(decl, how, s.target.start_byte, s.target.end_byte, "statement")
            if not python and pf is not None:
                for text, start, end, kind in _js_updates(pf, d):
                    if kind == "name":
                        decl = decls.get((fs.file, text)) if text not in locals_ else None
                        if decl is not None and decl.scope == "module":
                            add(decl, "rebind", start, end, "statement")
                        continue
                    how = "item_assignment" if kind == "subscript" else "attribute_assignment"
                    decl = _resolve_target(d, text, decls, locals_, classes, python, False, how)
                    if decl is not None:
                        add(decl, how, start, end, "statement")
            for c in calls_by_caller.get(d.id, ()):
                if c.callee_name in MUTATORS and c.callee_base is not None:
                    decl = _resolve_target(d, c.callee_base.text, decls, locals_, classes, python, True, "method_call")
                    if decl is not None:
                        add(decl, f"method_call:{c.callee_name}", c.start_byte, c.end_byte, "call")
    return sorted(found.values(), key=lambda w: (w.decl.id, w.function, w.how))


def _roots(cg: CodeGraph, endpoints: list[EndpointDef], spawn_edges: list[Edge]) -> dict[str, set[str]]:
    """Function -> the kinds of concurrent entry it can be reached from, with the entry named."""
    roots: dict[str, set[str]] = defaultdict(set)
    for ep in endpoints:
        hid = ep.handler_id or f"{ep.file}::{ep.handler}"
        if hid in cg.definitions:
            roots[hid].add("request handler")
    for e in spawn_edges:
        roots[e.target].add("spawned")
    graph: nx.DiGraph[str] = nx.DiGraph()
    for call in cg.edges:
        if call.kind != "decorator":
            graph.add_edge(call.caller, call.callee)
    reach: dict[str, set[str]] = defaultdict(set)
    for root in sorted(roots):
        below = {root} | (nx.descendants(graph, root) if root in graph else set())
        for fn in below:
            reach[fn] |= {f"{kind}: {root}" for kind in roots[root]}
    return reach


def build_concurrency(
    cg: CodeGraph, operations: OperationGraph, endpoints: list[EndpointDef], by_span: dict[tuple[str, int, int], ExternalCall],
) -> ConcurrencyResult:  # fmt: skip
    out = ConcurrencyResult()
    spawn_edges = _spawn_edges(cg, operations, by_span)
    out.edges += spawn_edges
    out.spawns = len(spawn_edges)

    decls = _declarations(cg)
    writes = _writes(cg, decls, _lock_names(cg, operations))
    reach = _roots(cg, endpoints, spawn_edges)
    by_decl: dict[str, list[_Write]] = defaultdict(list)
    for w in writes:
        by_decl[w.decl.id].append(w)
    for decl_id, group in sorted(by_decl.items()):
        decl = group[0].decl
        pf = cg.parsed.get(decl.file)
        concurrent = [w for w in group if reach.get(w.function)]
        unlocked = [w for w in concurrent if w.locked is False]
        attrs: dict[str, Any] = {
            "scope": decl.scope, "name": decl.key, "mutable_type": decl.mutable_type, "writers": len({w.function for w in group}),
            "written_by": sorted({w.function for w in group})[:MAX_LISTED], "concurrent_writers": len({w.function for w in concurrent}),
            "owasp_asi": ["ASI06"],
        }  # fmt: skip
        if any(w.locked is not None for w in group):
            attrs["unlocked_concurrent_writers"] = len({w.function for w in unlocked})
        s = decl.store.target
        out.nodes.append(
            Node(
                id=decl_id, type=NodeType.SHARED_STATE, name=decl.key,
                evidence=Evidence(file=decl.file, start_line=_line(pf, s.start_byte), end_line=_line(pf, s.start_byte),
                                  span=SyntaxSpan(node_type="statement", start_byte=s.start_byte, end_byte=s.end_byte),
                                  extraction_method="module or class variable that a function writes"),
                confidence=0.85, resolved_by=ResolvedBy.STATIC, attrs=attrs,
            )
        )  # fmt: skip
        out.shared_state += 1
        per_function: dict[str, list[_Write]] = defaultdict(list)
        for w in group:
            per_function[w.function].append(w)
        for function, ws in sorted(per_function.items()):
            roots = sorted(reach.get(function, ()))
            first = ws[0]
            edge_attrs: dict[str, Any] = {"how": sorted({w.how for w in ws}), "sites": len(ws), "concurrent": bool(roots)}
            if roots:
                edge_attrs["reached_by"] = roots[:5]
                out.concurrent_writes += 1
            if first.locked is not None:
                edge_attrs["locked"] = all(w.locked for w in ws)  # one unlocked write is enough to say False
            out.edges.append(
                Edge(source=function, target=decl_id, type=EdgeType.WRITES_TO,
                     evidence=Evidence(file=first.file, start_line=first.line, end_line=first.line,
                                       span=SyntaxSpan(node_type=first.node_type, start_byte=first.start_byte, end_byte=first.end_byte),
                                       extraction_method="write to shared state"),
                     confidence=0.85 if all(w.how in ("rebind", "item_assignment", "attribute_assignment") for w in ws) else 0.8,
                     resolved_by=ResolvedBy.STATIC, attrs=edge_attrs)  # fmt: skip
            )
    return out
