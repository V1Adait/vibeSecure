"""Which functions an expression can hold: the in-house part of call resolution.

mypy cannot say what `generate(...)` calls when `generate` is a parameter, or what `spec.gate(...)`
calls when `gate` is a field typed `Callable`. This module answers "which repo functions can this
expression evaluate to?" by following values, flow-insensitively and across functions:

- a parameter: the arguments passed for it at every resolved call of the function
- a local or module variable: every value assigned to it
- `obj.attr`: everything stored into that field of that class (assignments, constructor
  arguments, class-level defaults), for the class and the classes related to it
- `table[key]`, `table.get(key)`: every function put into that container (literals, item
  assignments, `append`/`update`/`setdefault`, comprehensions over another container)
- a call: what the called function returns (a nested function it returns is a closure)

Every step goes through a binding the code shows. One exception, marked as a guess: when the
object's type is unknown (`app.state.intake.process`, FastAPI's untyped state), an attribute
named like the method or field of exactly one repo class is taken to be that one. A name shared
by two classes is never guessed. Depth and cycle limits keep the search bounded on any input.
"""

from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from typing import Any

from tree_sitter import Node

from vibesecure.l1.parse import ParsedFile
from vibesecure.l1.resolve.structure import CallSite, Definition, FileStructure, Store

MAX_DEPTH = 8
ADDERS = frozenset({"append", "add", "insert", "appendleft", "setdefault", "extend", "update", "push", "unshift"})
GETTERS = frozenset({"get", "pop", "setdefault"})

Value = tuple[str, bool]  # (definition id, reached through a unique-name guess)
Key = tuple[str, str, int, int, str]  # ("value" or "container", file, start byte, end byte, scope)


@dataclass
class FlowIndex:
    """What the value search needs from the resolver. Filled by the resolver, then read only."""

    defs: dict[str, Definition]
    parsed: dict[str, ParsedFile]
    structures: dict[str, FileStructure]
    refs: dict[tuple[str, int, int], str]  # expressions mypy saw naming a repo function or class
    fields: dict[tuple[str, int, int], tuple[str, str]]  # `obj.attr` on a repo class field: (class id, attr)
    call_targets: Callable[[str, int], list[str]]  # resolved targets of the call ending at (file, byte)
    incoming: dict[str, list[tuple[CallSite, bool]]]  # calls reaching a function: (site, first param bound)
    related_classes: Callable[[str], set[str]]  # bases and subclasses of a class
    field_order: dict[str, tuple[str, ...]]  # dataclass field order, when known
    constructions: dict[str, list[CallSite]]  # constructor calls per class
    untyped: set[tuple[str, int, int]] = field(default_factory=set)  # `obj.attr` with obj of unknown type
    typed_files: set[str] = field(default_factory=set)  # files mypy analysed
    methods_by_name: dict[str, set[str]] = field(default_factory=dict)  # method name -> method ids
    field_owners: dict[str, set[str]] = field(default_factory=dict)  # field name -> classes that set it
    stores_by_name: dict[str, list[Store]] = field(default_factory=dict)
    calls_by_verb: dict[str, list[CallSite]] = field(default_factory=dict)  # container adder calls


def build_store_index(structures: Iterable[FileStructure]) -> tuple[dict[str, list[Store]], dict[str, list[CallSite]]]:
    by_name: dict[str, list[Store]] = {}
    by_verb: dict[str, list[CallSite]] = {}
    for fs in structures:
        for s in fs.stores:
            by_name.setdefault(s.target_name, []).append(s)
        for c in fs.calls:
            if c.callee_name in ADDERS and c.callee_base is not None:
                by_verb.setdefault(c.callee_name, []).append(c)
    return by_name, by_verb


def _guessed(values: Iterable[Value]) -> set[Value]:
    return {(v, True) for v, _ in values}


class ValueFinder:
    def __init__(self, index: FlowIndex) -> None:
        self.ix = index
        self._memo: dict[Key, frozenset[Value]] = {}
        # Answers cut short only by the depth limit, with the depth they were computed at. A later request at that
        # depth or deeper has the same budget or less: searching again would find the same values or fewer, so the
        # stored answer loses nothing.
        self._depth_memo: dict[Key, tuple[int, frozenset[Value]]] = {}
        self._active: set[Key] = set()
        self._cuts = 0  # branches cut by a cycle or the depth limit: results below one are partial
        self._cycle_cuts = 0  # the cycle cuts among them: a result below one depends on the search path, never reused
        self._nodes: dict[tuple[str, int, int, str], Node | None] = {}
        self._args: dict[tuple[str, str], list[tuple[CallSite, Any]]] = {}
        self._query: dict[Key, tuple[int, frozenset[Value]]] = {}  # this top-level search only
        self._adder_index: dict[tuple[str, str, str], list[CallSite]] | None = None
        self._store_index: tuple[dict[tuple[str, str, str], list[tuple[Store, Node]]], dict[tuple[tuple[str, str, str], str], list[tuple[Store, Node]]]] | None = None

    # ------------------------------------------------------------------ entry points

    def callee_values(self, site: CallSite) -> tuple[str, frozenset[Value]]:
        """(how, values) for the callee expression of an unresolved call."""
        node = self._node(site.file, site.callee.start_byte, site.callee.end_byte, site.callee.type)
        if node is None:
            return "unknown", frozenset()
        how = {"identifier": "local", "attribute": "field", "subscript": "container", "call": "closure"}.get(node.type, "value")
        if node.type == "identifier" and self._param_of(site.caller, self._text(site.file, node)) is not None:
            how = "callback"
        return how, self.values(site.file, site.caller, node, 0)

    def values_of_expr(self, file: str, scope: str, start: int, end: int, type_: str, depth: int = 0) -> frozenset[Value]:
        """`depth`: 0 from outside; hops inside the search (a parameter to its callers' arguments, a constructor
        argument, an adder call's argument) pass their own depth on, or MAX_DEPTH never applies across functions
        and the search can recurse until the C stack overflows (seen on guardrails)."""
        if type_ == "definition":
            did = self._def_at(file, start, end)
            return frozenset({(did, False)}) if did else frozenset()
        node = self._node(file, start, end, type_)
        return self.values(file, scope, node, depth) if node is not None else frozenset()

    # ------------------------------------------------------------------ core

    def values(self, file: str, scope: str, node: Node, depth: int) -> frozenset[Value]:
        return self._cached(("value", file, node.start_byte, node.end_byte, scope), depth, lambda: self._values(file, scope, node, depth))

    def _cached(self, key: Key, depth: int, compute: Callable[[], Iterable[Value]]) -> frozenset[Value]:
        """One search step with its memo, cycle guard and depth limit, shared by `values` and `container`."""
        if key in self._memo:
            return self._memo[key]
        if not self._active:
            self._query = {}  # a new top-level search
        partial = self._depth_memo.get(key)
        if partial is not None and depth >= partial[0]:
            self._cuts += 1  # still partial for whoever asked: callers must not store it as complete
            return partial[1]
        seen = self._query.get(key)
        if seen is not None and depth >= seen[0]:
            # Already explored in this search at this depth or shallower. Its answer may miss values cut by a cycle,
            # but those belong to an expression still open above us, which adds them to the final answer itself.
            # Without this, a dense web of functions passing one callback around is explored once per path
            # (exponential), not once per expression.
            self._cuts += 1
            self._cycle_cuts += 1  # depends on this search's path: never stored beyond it
            return seen[1]
        if key in self._active:
            self._cuts += 1
            self._cycle_cuts += 1
            return frozenset()
        if depth > MAX_DEPTH:
            self._cuts += 1
            return frozenset()
        cuts, cycle_cuts = self._cuts, self._cycle_cuts
        self._active.add(key)
        try:
            found = frozenset(compute())
        finally:
            self._active.discard(key)
        if self._cuts == cuts:  # a complete answer is reused anywhere
            self._memo[key] = found
        elif self._cycle_cuts == cycle_cuts:  # cut only by depth: reusable at this depth or deeper
            self._depth_memo[key] = (depth, found)
        self._query[key] = (depth, found)
        return found

    def _values(self, file: str, scope: str, node: Node, depth: int) -> set[Value]:
        ref = self.ix.refs.get((file, node.start_byte, node.end_byte))
        if ref is not None:
            return {(ref, False)}
        t = node.type
        if t in ("parenthesized_expression", "await") and node.named_children:
            inner = [c for c in node.named_children if c.type != "comment"]
            return set(self.values(file, scope, inner[0], depth + 1)) if inner else set()
        if t == "conditional_expression":
            kids = [c for c in node.named_children if c.type != "comment"]
            return self._union(file, scope, [kids[0], kids[-1]] if len(kids) >= 2 else kids, depth)
        if t == "boolean_operator":
            return self._union(file, scope, [c for c in (node.child_by_field_name("left"), node.child_by_field_name("right")) if c is not None], depth)
        if t in ("list", "tuple", "set", "expression_list"):
            return self._union(file, scope, [c for c in node.named_children if c.type != "comment"], depth)
        if t == "dictionary":
            return self._union(file, scope, [v for p in node.named_children if p.type == "pair" and (v := p.child_by_field_name("value")) is not None], depth)
        if t == "call":
            return self._call_values(file, scope, node, depth)
        if t == "identifier":
            return self._name_values(file, scope, self._text(file, node), depth)
        if t == "attribute":
            return self._attribute_values(file, scope, node, depth)
        if t == "subscript":
            value = node.child_by_field_name("value")
            return self.container(file, scope, value, depth + 1) if value is not None else set()
        return set()

    def _union(self, file: str, scope: str, nodes: list[Node], depth: int) -> set[Value]:
        out: set[Value] = set()
        for n in nodes:
            out |= self.values(file, scope, n, depth + 1)
        return out

    # ------------------------------------------------------------------ calls and returns

    def _call_values(self, file: str, scope: str, node: Node, depth: int) -> set[Value]:
        out: set[Value] = set()
        fn = node.child_by_field_name("function")
        if fn is not None and fn.type == "attribute":
            # `table.get(key)` / `table.pop(key)`: an element of the container
            attr, obj = fn.child_by_field_name("attribute"), fn.child_by_field_name("object")
            if attr is not None and obj is not None and self._text(file, attr) in GETTERS:
                out |= self.container(file, scope, obj, depth + 1)
        for target in self.ix.call_targets(file, node.end_byte):
            out |= self.returns(target, depth + 1)
        if not out and fn is not None and self._text(file, fn).rsplit(".", 1)[-1] == "partial":
            args = node.child_by_field_name("arguments")  # functools.partial(f, ...) holds f
            first = next((a for a in args.named_children if a.type != "comment"), None) if args is not None else None
            if first is not None:
                out |= self.values(file, scope, first, depth + 1)
        return out

    def returns(self, func_id: str, depth: int) -> set[Value]:
        d = self.ix.defs.get(func_id)
        if d is None or d.kind != "function":
            return set()
        out: set[Value] = set()
        for r in self.ix.structures[d.file].returns:
            if r.scope == func_id:
                node = self._node(d.file, r.value.start_byte, r.value.end_byte, r.value.type)
                if node is not None:
                    out |= self.values(d.file, func_id, node, depth + 1)
        return out

    # ------------------------------------------------------------------ names

    def _param_of(self, scope: str, name: str) -> Definition | None:
        d = self.ix.defs.get(scope)
        while d is not None and d.kind == "function":
            if any(p.name == name for p in d.params):
                return d
            if name in self.ix.structures[d.file].locals.get(d.id, frozenset()):
                return None
            d = self.ix.defs.get(d.parent) if d.parent else None
        return None

    def _name_values(self, file: str, scope: str, name: str, depth: int) -> set[Value]:
        """Python scoping: the innermost function that binds the name decides; class bodies do
        not enclose their methods; the module is the last scope."""
        out: set[Value] = set()
        d = self.ix.defs.get(scope)
        first = True
        while d is not None:
            if d.kind == "class" and not first:
                d = self.ix.defs.get(d.parent) if d.parent else None
                continue
            is_param = d.kind == "function" and any(p.name == name for p in d.params)
            if is_param:
                out |= self._param_values(d, name, depth)
            out |= self._assigned(file, d.id, name, depth)
            nested = f"{d.file}::{d.qualname}.{name}" if d.kind != "module" else f"{d.file}::{name}"
            if nested in self.ix.defs:
                out.add((nested, False))
            if d.kind == "module" or is_param or name in self.ix.structures[d.file].locals.get(d.id, frozenset()):
                return out
            first = False
            d = self.ix.defs.get(d.parent) if d.parent else None
        return out

    def _assigned(self, file: str, scope: str, name: str, depth: int) -> set[Value]:
        out: set[Value] = set()
        for s in self.ix.stores_by_name.get(name, ()):
            if s.file == file and s.scope == scope and s.target_kind == "name":
                node = self._node(file, s.value.start_byte, s.value.end_byte, s.value.type)
                if node is not None:
                    out |= self.values(file, scope, node, depth + 1)
        return out

    def _param_values(self, func: Definition, name: str, depth: int) -> set[Value]:
        out: set[Value] = set()
        for site, arg in self._param_args(func, name):
            out |= self.values_of_expr(site.file, site.caller, arg.value.start_byte, arg.value.end_byte, arg.value.type, depth + 1)
        return out

    def _param_args(self, func: Definition, name: str) -> list[tuple[CallSite, Any]]:
        """The argument each resolved call passes for parameter `name`. Fixed for one finder (the incoming calls are
        set before it is built), so it is worked out once per parameter instead of on every visit."""
        key = (func.id, name)
        if key in self._args:
            return self._args[key]
        found: list[tuple[CallSite, Any]] = []
        for site, bound in self.ix.incoming.get(func.id, ()):
            positional = [p for p in func.params if p.kind == "pos"]
            if bound and positional and func.is_method and not func.is_static:
                positional = positional[1:]
            arg = next((a for a in site.arguments if a.keyword == name), None)
            if arg is None:
                index = next((i for i, p in enumerate(positional) if p.name == name), None)
                plain = [a for a in site.arguments if a.keyword is None]
                unpacked = any(a.keyword == "*" for a in site.arguments)
                if index is not None and index < len(plain) and not unpacked:
                    arg = plain[index]
            if arg is not None:
                found.append((site, arg))
        self._args[key] = found
        return found

    # ------------------------------------------------------------------ fields

    def _attribute_values(self, file: str, scope: str, node: Node, depth: int) -> set[Value]:
        hit = self.ix.fields.get((file, node.start_byte, node.end_byte)) or self._self_field(file, scope, node)
        if hit is not None:
            return self.field_values(hit[0], hit[1], depth + 1)
        if not self._untyped(file, node):
            return set()
        attr_node = node.child_by_field_name("attribute")
        if attr_node is None:
            return set()
        attr = self._text(file, attr_node)
        owners = self.ix.field_owners.get(attr, set())
        methods = self.ix.methods_by_name.get(attr, set())
        if len(owners) == 1 and not methods:
            return _guessed(self.field_values(next(iter(owners)), attr, depth + 1))
        if len(methods) == 1 and not owners:
            return {(next(iter(methods)), True)}
        return set()

    def _untyped(self, file: str, node: Node) -> bool:
        return file not in self.ix.typed_files or (file, node.start_byte, node.end_byte) in self.ix.untyped

    def _self_field(self, file: str, scope: str, node: Node | None) -> tuple[str, str] | None:
        """`self.attr` inside a method, when mypy gave no field fact (an untyped file)."""
        if node is None or node.type != "attribute":
            return None
        obj, attr = node.child_by_field_name("object"), node.child_by_field_name("attribute")
        if obj is None or attr is None or obj.type != "identifier":
            return None
        d = self.ix.defs.get(scope)
        while d is not None and d.kind == "function" and not d.is_method:
            d = self.ix.defs.get(d.parent) if d.parent else None
        if d is None or not d.is_method or d.is_static or not d.params or d.params[0].name != self._text(file, obj):
            return None
        cls = self.ix.defs.get(d.parent) if d.parent else None
        return (cls.id, self._text(file, attr)) if cls is not None and cls.kind == "class" else None

    def store_owner(self, s: Store) -> tuple[str, bool] | None:
        """(class id, guessed) for an attribute store `obj.attr = value`."""
        target = self._node(s.file, s.target.start_byte, s.target.end_byte, s.target.type)
        hit = self.ix.fields.get((s.file, s.target.start_byte, s.target.end_byte)) or self._self_field(s.file, s.scope, target)
        if hit is not None:
            return hit[0], False
        if target is not None and self._untyped(s.file, target):
            owners = self.ix.field_owners.get(s.target_name, set())
            if len(owners) == 1 and not self.ix.methods_by_name.get(s.target_name):
                return next(iter(owners)), True
        return None

    def field_values(self, class_id: str, attr: str, depth: int) -> set[Value]:
        classes = self.ix.related_classes(class_id) | {class_id}
        out: set[Value] = set()
        for s in self.ix.stores_by_name.get(attr, ()):
            guessed = False
            if s.target_kind == "attribute":
                owner = self.store_owner(s)
                if owner is None or owner[0] not in classes:
                    continue
                guessed = owner[1]
            elif not (s.target_kind == "name" and s.in_class_body and s.scope in classes):
                continue
            node = self._node(s.file, s.value.start_byte, s.value.end_byte, s.value.type)
            if node is not None:
                found = self.values(s.file, s.scope, node, depth + 1)
                out |= _guessed(found) if guessed else found
        for cls in classes:
            order = self.ix.field_order.get(cls, ())
            for site in self.ix.constructions.get(cls, ()):
                arg = next((a for a in site.arguments if a.keyword == attr), None)
                if arg is None and attr in order:
                    plain = [a for a in site.arguments if a.keyword is None]
                    i = order.index(attr)
                    arg = plain[i] if i < len(plain) else None
                if arg is not None:
                    out |= self.values_of_expr(site.file, site.caller, arg.value.start_byte, arg.value.end_byte, arg.value.type, depth + 1)
        return out

    # ------------------------------------------------------------------ containers

    def container(self, file: str, scope: str, node: Node, depth: int) -> set[Value]:
        """Functions held as elements of the container that `node` refers to. Memoised and cycle-guarded like
        `values`: it calls itself through assignments and returns (`TOOLS = build()`), and without that it was
        recomputed on every visit (agno: value flow never finished)."""
        return set(self._cached(("container", file, node.start_byte, node.end_byte, scope), depth, lambda: self._container(file, scope, node, depth)))

    def _container(self, file: str, scope: str, node: Node, depth: int) -> set[Value]:
        same = self._same_container(file, scope, node)
        if same is None:
            if node.type == "call":  # a container returned by a function
                out: set[Value] = set()
                for target in self.ix.call_targets(file, node.end_byte):
                    d = self.ix.defs.get(target)
                    if d is None:
                        continue
                    for r in self.ix.structures[d.file].returns:
                        rn = self._node(d.file, r.value.start_byte, r.value.end_byte, r.value.type) if r.scope == target else None
                        if rn is not None:
                            out |= self.container(d.file, target, rn, depth + 1)
                return out
            if node.type in ("list", "tuple", "set", "dictionary"):
                return set(self.values(file, scope, node, depth + 1))
            return set()
        out = set()
        whole, items = self._container_stores()
        # Whole-container assignments: TOOLS = {...}, self._handlers = [...], TOOLS = build()
        for s, value in whole.get(same, ()):
            if value.type in ("dictionary_comprehension", "list_comprehension", "set_comprehension"):
                out |= self._comprehension(s.file, s.scope, value, depth + 1)
            elif value.type in ("list", "tuple", "set", "dictionary"):
                out |= self.values(s.file, s.scope, value, depth + 1)
            else:
                out |= self.container(s.file, s.scope, value, depth + 1)
        # Item assignments: TOOLS[name] = fn (stores written with the same text for the base, as before)
        for s, value in items.get((same, "".join(self._text(file, node).split())), ()):
            out |= self.values(s.file, s.scope, value, depth + 1)
        # Adder calls: TOOLS.append(fn), self._handlers.update({...})
        for c in self._adders().get(same, ()):
            for a in c.arguments:
                if a.keyword not in ("*", "**"):
                    out |= self.values_of_expr(c.file, c.caller, a.value.start_byte, a.value.end_byte, a.value.type, depth + 1)
        return out

    def _container_stores(self) -> tuple[dict[tuple[str, str, str], list[tuple[Store, Node]]], dict[tuple[tuple[str, str, str], str], list[tuple[Store, Node]]]]:
        """Stores grouped by the container they write, built once: whole-container assignments by container, and
        item assignments by (container, the base's text). Before, every lookup worked out the container of every
        store sharing the name across the repo (59% of agno's time in value flow)."""
        if self._store_index is None:
            whole: dict[tuple[str, str, str], list[tuple[Store, Node]]] = {}
            items: dict[tuple[tuple[str, str, str], str], list[tuple[Store, Node]]] = {}
            for name, stores in self.ix.stores_by_name.items():
                for s in stores:
                    value = self._node(s.file, s.value.start_byte, s.value.end_byte, s.value.type)
                    if value is None:
                        continue
                    if s.target_kind in ("name", "attribute"):
                        target = self._node(s.file, s.target.start_byte, s.target.end_byte, s.target.type)
                        same = self._same_container(s.file, s.scope, target)
                        if same is not None and same[2] == name:
                            whole.setdefault(same, []).append((s, value))
                    elif s.target_kind == "subscript" and s.target_base is not None:
                        base = self._node(s.file, s.target_base.start_byte, s.target_base.end_byte, s.target_base.type)
                        same = self._same_container(s.file, s.scope, base) if base is not None else None
                        if same is not None:
                            items.setdefault((same, name), []).append((s, value))
            self._store_index = (whole, items)
        return self._store_index

    def _adders(self) -> dict[tuple[str, str, str], list[CallSite]]:
        """Adder calls grouped by the container they add to. Built once: before, every container lookup worked out
        the container of every adder call in the repo (6.9 million times on guardrails)."""
        if self._adder_index is None:
            index: dict[tuple[str, str, str], list[CallSite]] = {}
            for verb in ADDERS:
                for c in self.ix.calls_by_verb.get(verb, ()):
                    if c.callee_base is None:
                        continue
                    base = self._node(c.file, c.callee_base.start_byte, c.callee_base.end_byte, c.callee_base.type)
                    same = self._same_container(c.file, c.caller, base) if base is not None else None
                    if same is not None:
                        index.setdefault(same, []).append(c)
            self._adder_index = index
        return self._adder_index

    def _comprehension(self, file: str, scope: str, node: Node, depth: int) -> set[Value]:
        body = node.child_by_field_name("body")
        clause = next((c for c in node.named_children if c.type == "for_in_clause"), None)
        if body is None or clause is None:
            return set()
        value = body.child_by_field_name("value") if body.type == "pair" else body
        left, right = clause.child_by_field_name("left"), clause.child_by_field_name("right")
        if value is None or left is None or right is None:
            return set()
        if self._text(file, value) == self._text(file, left):
            return self.container(file, scope, right, depth + 1)
        return set()

    def _same_container(self, file: str, scope: str, node: Node | None) -> tuple[str, str, str] | None:
        """An identity for the container a name or field expression refers to."""
        if node is None:
            return None
        if node.type == "identifier":
            name = self._text(file, node)
            d = self.ix.defs.get(scope)
            while d is not None:
                if d.kind == "module" or name in self.ix.structures[d.file].locals.get(d.id, frozenset()) or any(p.name == name for p in d.params):
                    return ("name", d.id, name)
                d = self.ix.defs.get(d.parent) if d.parent else None
            return ("name", f"{file}::<module>", name)
        if node.type == "attribute":
            hit = self.ix.fields.get((file, node.start_byte, node.end_byte)) or self._self_field(file, scope, node)
            if hit is not None:
                return ("field", hit[0], hit[1])
        return None

    # ------------------------------------------------------------------ helpers

    def _node(self, file: str, start: int, end: int, type_: str) -> Node | None:
        # Cached: the same span is looked up millions of times on a mid-size repo (196 s of a 494 s profile on guardrails).
        key = (file, start, end, type_)
        if key in self._nodes:
            return self._nodes[key]
        pf = self.ix.parsed.get(file)
        node: Node | None = None
        if pf is not None and type_ != "definition":
            node = pf.root.descendant_for_byte_range(start, end)
            while node is not None and node.parent is not None and node.type != type_ and (node.parent.start_byte, node.parent.end_byte) == (start, end):
                node = node.parent
            if node is not None and (node.start_byte, node.end_byte) != (start, end):
                node = None
        self._nodes[key] = node
        return node

    def _text(self, file: str, node: Node) -> str:
        return self.ix.parsed[file].text(node)

    def _def_at(self, file: str, start: int, end: int) -> str:
        fs = self.ix.structures.get(file)
        for d in fs.definitions if fs is not None else ():
            if d.start_byte == start and d.end_byte == end:
                return d.id
        return ""
