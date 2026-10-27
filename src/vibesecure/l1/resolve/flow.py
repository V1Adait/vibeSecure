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

from tree_sitter import Node

from vibesecure.l1.parse import ParsedFile
from vibesecure.l1.resolve.structure import CallSite, Definition, FileStructure, Store

MAX_DEPTH = 8
ADDERS = frozenset({"append", "add", "insert", "appendleft", "setdefault", "extend", "update", "push", "unshift"})
GETTERS = frozenset({"get", "pop", "setdefault"})

Value = tuple[str, bool]  # (definition id, reached through a unique-name guess)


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
        self._memo: dict[tuple[str, int, int, str], frozenset[Value]] = {}
        self._active: set[tuple[str, int, int, str]] = set()
        self._cuts = 0  # branches cut by a cycle or the depth limit: results below one are partial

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

    def values_of_expr(self, file: str, scope: str, start: int, end: int, type_: str) -> frozenset[Value]:
        if type_ == "definition":
            did = self._def_at(file, start, end)
            return frozenset({(did, False)}) if did else frozenset()
        node = self._node(file, start, end, type_)
        return self.values(file, scope, node, 0) if node is not None else frozenset()

    # ------------------------------------------------------------------ core

    def values(self, file: str, scope: str, node: Node, depth: int) -> frozenset[Value]:
        key = (file, node.start_byte, node.end_byte, scope)
        if key in self._memo:
            return self._memo[key]
        if key in self._active or depth > MAX_DEPTH:
            self._cuts += 1
            return frozenset()
        cuts = self._cuts
        self._active.add(key)
        try:
            found = frozenset(self._values(file, scope, node, depth))
        finally:
            self._active.discard(key)
        if self._cuts == cuts:  # only a complete answer is reused
            self._memo[key] = found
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
                out |= self.values_of_expr(site.file, site.caller, arg.value.start_byte, arg.value.end_byte, arg.value.type)
        return out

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
                    out |= self.values_of_expr(site.file, site.caller, arg.value.start_byte, arg.value.end_byte, arg.value.type)
        return out

    # ------------------------------------------------------------------ containers

    def container(self, file: str, scope: str, node: Node, depth: int) -> set[Value]:
        """Functions held as elements of the container that `node` refers to."""
        if depth > MAX_DEPTH:
            return set()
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
        name = same[2]
        # Whole-container assignments: TOOLS = {...}, self._handlers = [...], TOOLS = build()
        for s in self.ix.stores_by_name.get(name, ()):
            if s.target_kind not in ("name", "attribute"):
                continue
            target_node = self._node(s.file, s.target.start_byte, s.target.end_byte, s.target.type)
            if self._same_container(s.file, s.scope, target_node) != same:
                continue
            value = self._node(s.file, s.value.start_byte, s.value.end_byte, s.value.type)
            if value is None:
                continue
            if value.type in ("dictionary_comprehension", "list_comprehension", "set_comprehension"):
                out |= self._comprehension(s.file, s.scope, value, depth + 1)
            elif value.type in ("list", "tuple", "set", "dictionary"):
                out |= self.values(s.file, s.scope, value, depth + 1)
            else:
                out |= self.container(s.file, s.scope, value, depth + 1)
        # Item assignments: TOOLS[name] = fn
        for s in self.ix.stores_by_name.get("".join(self._text(file, node).split()), ()):
            if s.target_kind == "subscript" and s.target_base is not None:
                base = self._node(s.file, s.target_base.start_byte, s.target_base.end_byte, s.target_base.type)
                value = self._node(s.file, s.value.start_byte, s.value.end_byte, s.value.type)
                if base is not None and value is not None and self._same_container(s.file, s.scope, base) == same:
                    out |= self.values(s.file, s.scope, value, depth + 1)
        # Adder calls: TOOLS.append(fn), self._handlers.update({...})
        for verb in ADDERS:
            for c in self.ix.calls_by_verb.get(verb, ()):
                if c.callee_base is None:
                    continue
                base = self._node(c.file, c.callee_base.start_byte, c.callee_base.end_byte, c.callee_base.type)
                if base is None or self._same_container(c.file, c.caller, base) != same:
                    continue
                for a in c.arguments:
                    if a.keyword not in ("*", "**"):
                        out |= self.values_of_expr(c.file, c.caller, a.value.start_byte, a.value.end_byte, a.value.type)
        return out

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
        pf = self.ix.parsed.get(file)
        if pf is None or type_ == "definition":
            return None
        node: Node | None = pf.root.descendant_for_byte_range(start, end)
        while node is not None and node.parent is not None and node.type != type_ and (node.parent.start_byte, node.parent.end_byte) == (start, end):
            node = node.parent
        if node is None or (node.start_byte, node.end_byte) != (start, end):
            return None
        return node

    def _text(self, file: str, node: Node) -> str:
        return self.ix.parsed[file].text(node)

    def _def_at(self, file: str, start: int, end: int) -> str:
        fs = self.ix.structures.get(file)
        for d in fs.definitions if fs is not None else ():
            if d.start_byte == start and d.end_byte == end:
                return d.id
        return ""
