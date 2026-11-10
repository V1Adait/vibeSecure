"""Where the content of an expression comes from: traced backwards through the code.

Given the prompt argument of a model call, this finds what makes up that prompt: literal text
written in the repo, rows read from a database, documents returned by a vector search, a tool's
result, the output of another model call, or a function parameter whose callers were not found
(an entry point's input). Content is followed through variables, `list.append`, returns and
`yield`s, constructor arguments, fields and callbacks, using the call graph's bindings.

Library calls labelled as an operation (a database read, an HTTP request...) are where tracing
stops: they are the source. Calls that only reshape data (`list(x)`, `"\\n".join(parts)`, a message
constructor) pass their inputs through. Visits are capped, so tracing stays bounded on any input.
"""

from collections.abc import Callable
from dataclasses import dataclass, field, replace

from pydantic import JsonValue
from tree_sitter import Node

from vibesecure.l1.harness.segments import role_from_symbol, role_from_word
from vibesecure.l1.parse import JS_FAMILY
from vibesecure.l1.resolve.callgraph import CodeGraph, ExternalCall
from vibesecure.l1.resolve.flow import ADDERS, FlowIndex
from vibesecure.l1.resolve.structure import CallSite, Definition

MAX_DEPTH = 60  # syntax steps: a prompt built five functions away is easily 30 deep
MAX_VISITS = 4000  # what really bounds the work
STOP_OPERATIONS = frozenset({
    "llm_call", "embedding", "agent_run", "vector_query", "mcp_client", "http_request", "db_read",
    "file_read", "secret_read", "queue", "code_exec", "shell", "deserialize",
})  # fmt: skip


MAX_HOPS = 48  # a path longer than this is cut at its far end and says so
# Expressions that only wrap another one: they add no step of their own to a path.
WRAPPERS = frozenset({
    "parenthesized_expression", "await", "await_expression", "named_expression", "keyword_argument",
    "list_splat", "dictionary_splat", "spread_element", "as_expression", "non_null_expression",
    "satisfies_expression", "type_assertion", "comment", "expression_statement",
})  # fmt: skip


@dataclass(frozen=True, slots=True)
class Hop:
    """One step of a path: an expression the data passed through."""

    file: str
    start_byte: int
    end_byte: int
    line: int
    scope: str
    kind: str  # the syntax type ("identifier", "call", "attribute"), or "sink call"
    name: str = ""  # the identifier or attribute written there; never an arbitrary expression

    def as_json(self) -> dict[str, JsonValue]:
        out: dict[str, JsonValue] = {
            "file": self.file, "line": self.line, "start_byte": self.start_byte, "end_byte": self.end_byte,
            "kind": self.kind, "scope": self.scope,
        }  # fmt: skip
        if self.name:
            out["name"] = self.name
        return out


@dataclass(frozen=True, slots=True)
class Origin:
    kind: str  # "text", "operation", "tool_result", "parameter", "field"
    file: str
    start_byte: int
    end_byte: int
    start_line: int
    scope: str  # the definition the origin sits in
    detail: str  # text excerpt, "operation|symbol", "def_id:param", or the expression
    # How the data got from here to the expression that was traced, nearest step first. Not part of
    # the origin's identity: two routes to the same origin are one origin, and the first one found
    # (the order of the code below, so the same on every run) is the one kept.
    via: tuple[Hop, ...] = field(default=(), compare=False)
    cut: bool = field(default=False, compare=False)  # more steps existed than MAX_HOPS
    # The role written beside this content: `{"role": "system", "content": x}` or `SystemMessage(x)`
    # (segments.py). Not part of identity, like the route.
    role: str = field(default="", compare=False)


@dataclass
class _Budget:
    visits: int = 0
    cuts: int = 0  # times a branch was cut by a cycle or a limit: results below one are partial
    root: str = ""  # the scope tracing started in
    want: "Callable[[Origin], bool] | None" = None  # a yes/no question: stop at the first origin this accepts
    hit: bool = False


@dataclass
class ContentTracer:
    graph: CodeGraph
    operations: dict[tuple[str, int], tuple[ExternalCall, str]]  # (file, call end byte) -> (call, operation)
    # Functions whose result is a boundary, not something to trace through: a tool's output enters
    # the prompt as a tool result (the indirect-injection path), whatever the tool did inside.
    stops: dict[str, str] = field(default_factory=dict)  # function id -> origin kind ("tool_result")
    _memo: dict[tuple[str, int, int, str], frozenset[Origin]] = field(default_factory=dict)
    names_cache: dict[tuple[str, int, str], frozenset[str]] = field(default_factory=dict)  # store names per labelled call
    last_cuts: int = 0  # branches the latest trace() had to cut (a cycle, depth or visit limit): its result is partial

    def __post_init__(self) -> None:
        assert self.graph.flow is not None
        self.ix: FlowIndex = self.graph.flow
        self.defs = self.graph.definitions
        # `messages.append(x)`, `parts.push(x)`: looked up by (file, function, container text) instead of
        # scanning every such call in the repo for each name traced (that was most of the run time).
        self._adders: dict[tuple[str, str, str], list[CallSite]] = {}
        # What reaches a parameter does not depend on which reference to it asked: explore its callers once.
        self._param_memo: dict[tuple[str, str], frozenset[Origin]] = {}
        for verb in ADDERS:
            for c in self.ix.calls_by_verb.get(verb, ()):
                if c.callee_base is not None:
                    self._adders.setdefault((c.file, c.caller, c.callee_base.text), []).append(c)

    # ------------------------------------------------------------------ entry

    def trace(self, file: str, scope: str, start: int, end: int, want: Callable[[Origin], bool] | None = None) -> frozenset[Origin]:
        """Everything that reaches the expression. With `want`, a yes/no question ("does any origin like this reach it?"):
        the trace stops at the first origin `want` accepts and the result is partial (it holds that origin, maybe not
        all). The search order is the same as without `want`, so the answer to the question is the same, but the
        work is not spent on branches that cannot change it. Nothing from a stopped trace is memoized."""
        node = self._node(file, start, end)
        if node is None:
            return frozenset()
        budget = _Budget(root=scope, want=want)
        found = frozenset(self._trace(file, scope, node, 0, set(), budget))
        self.last_cuts = budget.cuts
        return found

    # ------------------------------------------------------------------ core

    def _trace(self, file: str, scope: str, node: Node, depth: int, active: set[tuple[str, int, int, str]], budget: _Budget) -> set[Origin]:
        key = (file, node.start_byte, node.end_byte, scope)
        if scope in self.stops and scope != budget.root:
            # Entering a tool's own code by any route (its return, a result object it builds, a
            # field it sets): what comes out of it is a tool result, the boundary to report.
            fn = self.defs.get(scope)
            if fn is not None:
                return {Origin(self.stops[scope], fn.file, fn.start_byte, fn.end_byte, fn.start_line, scope, scope)}
        if key in self._memo:
            found_memo = set(self._memo[key])
            if budget.want is not None and any(budget.want(o) for o in found_memo):
                budget.hit = True
            return found_memo
        if budget.hit:  # the question is answered: the rest of the search cannot change it
            budget.cuts += 1  # so no result above this point is complete, and none is memoized
            return set()
        budget.visits += 1
        if key in active or depth > MAX_DEPTH or budget.visits > MAX_VISITS:
            budget.cuts += 1
            return set()
        cuts = budget.cuts
        active.add(key)
        try:
            found = self._rules(file, scope, node, depth, active, budget)
        finally:
            active.discard(key)
        if node.type not in WRAPPERS:
            found = {self._hopped(o, file, scope, node) for o in found}
        if node.type in ("dictionary", "object") and found:
            role = self._message_role(file, node)
            if role:
                found = {o if o.role else replace(o, role=role) for o in found}
        if budget.cuts == cuts:  # complete: safe to reuse from anywhere
            self._memo[key] = frozenset(found)
        if budget.want is not None and not budget.hit and any(budget.want(o) for o in found):
            budget.hit = True
        return found

    def _each(self, file: str, scope: str, nodes: list[Node], depth: int, active: set[tuple[str, int, int, str]], budget: _Budget) -> set[Origin]:
        out: set[Origin] = set()
        for n in nodes:
            if n.type != "comment":
                out |= self._trace(file, scope, n, depth + 1, active, budget)
        return out

    def _rules(self, file: str, scope: str, node: Node, depth: int, active: set[tuple[str, int, int, str]], budget: _Budget) -> set[Origin]:
        if self.graph.parsed[file].language in JS_FAMILY:
            from vibesecure.l1.harness import content_js  # lazily: content_js imports this module

            return content_js.rules(self, file, scope, node, depth, active, budget)
        t = node.type
        if t in ("string", "concatenated_string"):
            out = {self._origin("text", file, scope, node, self._excerpt(file, node))}
            parts = [i.named_children[0] for i in _walk_type(node, "interpolation") if i.named_children]
            return out | self._each(file, scope, parts, depth, active, budget)
        if t in ("list_splat", "dictionary_splat"):
            return self._each(file, scope, list(node.named_children), depth, active, budget)
        if t in ("parenthesized_expression", "await", "named_expression", "keyword_argument"):
            inner = node.child_by_field_name("value") or (node.named_children[-1] if node.named_children else None)
            return self._each(file, scope, [inner], depth, active, budget) if inner is not None else set()
        if t in ("list", "tuple", "set", "expression_list"):
            return self._each(file, scope, list(node.named_children), depth, active, budget)
        if t == "dictionary":
            return self._each(file, scope, [v for p in node.named_children if p.type == "pair" and (v := p.child_by_field_name("value"))], depth, active, budget)
        if t in ("list_comprehension", "generator_expression", "set_comprehension"):
            body = node.child_by_field_name("body")
            return self._each(file, scope, [body], depth, active, budget) if body is not None else set()
        if t in ("binary_operator", "boolean_operator"):
            return self._each(file, scope, [c for c in (node.child_by_field_name("left"), node.child_by_field_name("right")) if c], depth, active, budget)
        if t == "conditional_expression":
            kids = [c for c in node.named_children if c.type != "comment"]
            return self._each(file, scope, [kids[0], kids[-1]] if len(kids) >= 2 else kids, depth, active, budget)
        if t == "subscript":
            value = node.child_by_field_name("value")
            return self._each(file, scope, [value], depth, active, budget) if value is not None else set()
        if t == "call":
            return self._call(file, scope, node, depth, active, budget)
        if t == "identifier":
            return self._name(file, scope, self._text(file, node), node, depth, active, budget)
        if t == "attribute":
            return self._attribute(file, scope, node, depth, active, budget)
        return set()

    # ------------------------------------------------------------------ calls

    def _call(self, file: str, scope: str, node: Node, depth: int, active: set[tuple[str, int, int, str]], budget: _Budget) -> set[Origin]:
        fn = node.child_by_field_name("function") or node.child_by_field_name("constructor")
        args = node.child_by_field_name("arguments")
        if args is not None and args.type == "template_string":  # a tagged template: sql`...`
            arg_nodes = [args]
        else:
            arg_nodes = [a for a in args.named_children if a.type != "comment"] if args is not None else []
        op = self.operations.get((file, node.end_byte))
        if op is not None:
            ext, operation = op
            if operation in STOP_OPERATIONS:
                return {self._origin("operation", file, scope, node, f"{operation}|{ext.symbol}")}
            # prompt_build, none, ...: data passes through (message objects, joins, list(...))
            out = self._each(file, scope, arg_nodes, depth, active, budget)
            role = role_from_symbol(ext.symbol) if operation == "prompt_build" else ""
            if role:  # SystemMessage(...), ChatCompletionToolMessageParam(...)
                out = {o if o.role else replace(o, role=role) for o in out}
            if fn is not None and fn.type in ("attribute", "member_expression") and (obj := fn.child_by_field_name("object")) is not None:
                out |= self._trace(file, scope, obj, depth + 1, active, budget)
            return out
        targets = self.ix.call_targets(file, node.end_byte)
        if targets:
            out = set()
            for target in targets:
                if target in self.stops:
                    out.add(self._origin(self.stops[target], file, scope, node, target))
                    continue
                d = self.defs.get(target)
                if d is None:
                    continue
                if d.kind == "class":  # our own message or prompt type: its arguments are the content
                    out |= self._each(file, scope, arg_nodes, depth, active, budget)
                    continue
                for r in self.ix.structures[d.file].returns:
                    if r.scope == target:
                        rn = self._node(d.file, r.value.start_byte, r.value.end_byte)
                        if rn is not None:
                            out |= self._trace(d.file, target, rn, depth + 1, active, budget)
            return out
        # Unknown call, often a builtin or an unlabelled library: what goes in may come out.
        out = self._each(file, scope, arg_nodes, depth, active, budget)
        if fn is not None and fn.type in ("attribute", "member_expression") and (obj := fn.child_by_field_name("object")) is not None:
            out |= self._trace(file, scope, obj, depth + 1, active, budget)
        return out

    # ------------------------------------------------------------------ names

    def _name(self, file: str, scope: str, name: str, node: Node, depth: int, active: set[tuple[str, int, int, str]], budget: _Budget) -> set[Origin]:
        # A comprehension's own variable (`for row in history`): its elements' origin.
        parent = node.parent
        while parent is not None and parent.type not in ("function_definition", "module"):
            if parent.type in ("list_comprehension", "generator_expression", "set_comprehension", "dictionary_comprehension"):
                for clause in (c for c in parent.named_children if c.type == "for_in_clause"):
                    left, right = clause.child_by_field_name("left"), clause.child_by_field_name("right")
                    if left is not None and right is not None and self._text(file, left) == name:
                        return self._trace(file, scope, right, depth + 1, active, budget)
            parent = parent.parent
        js = self.graph.parsed[file].language in JS_FAMILY
        if js:
            from vibesecure.l1.harness import content_js

            receiver = content_js.callback_source(self, file, node, name)
            if receiver is not None:
                return self._trace(file, scope, receiver, depth + 1, active, budget)
        out: set[Origin] = set()
        d = self.defs.get(scope)
        first = True
        while d is not None:
            if d.kind == "class" and not first:
                d = self.defs.get(d.parent) if d.parent else None
                continue
            is_param = d.kind == "function" and any(p.name == name for p in d.params)
            if is_param:
                out |= self._param(d, name, depth, active, budget)
            elif js and d.kind == "function" and (at := content_js.destructured(self, d, name)) is not None:
                is_param = True
                out |= content_js.destructured_param(self, d, name, at, depth, active, budget)
            out |= self._assigned(d, name, depth, active, budget)
            if d.kind == "module" and not out:
                out |= self._imported(d.file, name, depth, active, budget)  # a constant defined in another file: `from .base import PROMPT`
            if d.kind == "module" or is_param or name in self.ix.structures[d.file].locals.get(d.id, frozenset()):
                return out
            first = False
            d = self.defs.get(d.parent) if d.parent else None
        return out

    def _imported(self, file: str, name: str, depth: int, active: set[tuple[str, int, int, str]], budget: _Budget) -> set[Origin]:
        """What a name this file imports from another repo file is there (followed through re-exports, a few hops)."""
        follow = self.graph.imported_name
        if follow is None:
            return set()
        here, local = file, name
        for _ in range(4):
            hit = follow(here, local)
            if hit is None:
                return set()
            there, remote = hit
            module = next((d for d in self.graph.by_file.get(there, ()) if d.kind == "module"), None)
            if module is None:
                return set()
            found = self._assigned(module, remote, depth, active, budget)
            if found:
                return found
            here, local = there, remote  # not assigned there: perhaps re-exported from yet another file
        return set()

    def _assigned(self, d: Definition, name: str, depth: int, active: set[tuple[str, int, int, str]], budget: _Budget) -> set[Origin]:
        out: set[Origin] = set()
        for s in self.ix.stores_by_name.get(name, ()):
            if s.file == d.file and s.scope == d.id and s.target_kind == "name":
                value = self._node(s.file, s.value.start_byte, s.value.end_byte)
                if value is not None:
                    out |= self._trace(s.file, d.id, value, depth + 1, active, budget)
        # `messages.append(x)`, `parts.extend(...)` on that local list
        for c in self._adders.get((d.file, d.id, name), ()):
            for a in c.arguments:
                an = self._node(c.file, a.value.start_byte, a.value.end_byte)
                if an is not None:
                    out |= self._trace(c.file, d.id, an, depth + 1, active, budget)
        return out

    def _param(self, func: Definition, name: str, depth: int, active: set[tuple[str, int, int, str]], budget: _Budget) -> set[Origin]:
        key = (func.id, name)
        if key in self._param_memo:
            return set(self._param_memo[key])
        cuts = budget.cuts
        found = self._param_uncached(func, name, depth, active, budget)
        if budget.cuts == cuts:  # complete (no cycle or limit cut a branch): safe to reuse from anywhere
            self._param_memo[key] = frozenset(found)
        return found

    def _param_uncached(self, func: Definition, name: str, depth: int, active: set[tuple[str, int, int, str]], budget: _Budget) -> set[Origin]:
        sites = self.ix.incoming.get(func.id, [])
        if not sites:
            return {Origin("parameter", func.file, func.start_byte, func.start_byte, func.start_line, func.id, f"{func.id}:{name}")}
        out: set[Origin] = set()
        positional = [p for p in func.params if p.kind == "pos"]
        for site, bound in sites:
            pos = positional[1:] if bound and positional and func.is_method and not func.is_static else positional
            arg = next((a for a in site.arguments if a.keyword == name), None)
            if arg is None:
                index = next((i for i, p in enumerate(pos) if p.name == name), None)
                plain = [a for a in site.arguments if a.keyword is None]
                if index is not None and index < len(plain):
                    arg = plain[index]
            if arg is None or arg.value.type == "definition":
                continue
            an = self._node(site.file, arg.value.start_byte, arg.value.end_byte)
            if an is not None:
                out |= self._trace(site.file, site.caller, an, depth + 1, active, budget)
        return out

    def _attribute(self, file: str, scope: str, node: Node, depth: int, active: set[tuple[str, int, int, str]], budget: _Budget) -> set[Origin]:
        # A field of a value carries that value's origin too: `m.content` for a row read from the
        # database is database content. Not for `self` and `cls`, which are the object itself.
        base: set[Origin] = set()
        obj = node.child_by_field_name("object")
        if obj is not None and not (obj.type == "identifier" and self._text(file, obj) in ("self", "cls")):
            base = self._trace(file, scope, obj, depth + 1, active, budget)
        return base | self._field(file, scope, node, depth, active, budget)

    def _field(self, file: str, scope: str, node: Node, depth: int, active: set[tuple[str, int, int, str]], budget: _Budget) -> set[Origin]:
        hit = self.ix.fields.get((file, node.start_byte, node.end_byte))
        if hit is None:
            return {self._origin("field", file, scope, node, self._text(file, node)[:120])}
        cls, attr = hit
        classes = self.ix.related_classes(cls) | {cls}
        out: set[Origin] = set()
        for s in self.ix.stores_by_name.get(attr, ()):
            owner = self.ix.fields.get((s.file, s.target.start_byte, s.target.end_byte))
            in_body = s.target_kind == "name" and s.in_class_body and s.scope in classes
            if in_body or (s.target_kind == "attribute" and owner is not None and owner[0] in classes):
                value = self._node(s.file, s.value.start_byte, s.value.end_byte)
                if value is not None:
                    out |= self._trace(s.file, s.scope, value, depth + 1, active, budget)
        for c in classes:
            order = self.ix.field_order.get(c, ())
            for site in self.ix.constructions.get(c, ()):
                arg = next((a for a in site.arguments if a.keyword == attr), None)
                if arg is None and attr in order:
                    plain = [a for a in site.arguments if a.keyword is None]
                    arg = plain[order.index(attr)] if order.index(attr) < len(plain) else None
                if arg is not None and arg.value.type != "definition":
                    an = self._node(site.file, arg.value.start_byte, arg.value.end_byte)
                    if an is not None:
                        out |= self._trace(site.file, site.caller, an, depth + 1, active, budget)
        return out or {self._origin("field", file, scope, node, self._text(file, node)[:120])}

    # ------------------------------------------------------------------ helpers

    def _message_role(self, file: str, node: Node) -> str:
        """The role of a message written as a dict or object: its `role` entry, when it is a literal."""
        for p in node.named_children:
            key, value = p.child_by_field_name("key"), p.child_by_field_name("value")
            if p.type == "pair" and key is not None and value is not None and value.type == "string":
                if self._text(file, key).strip("'\"`").casefold() == "role":
                    return role_from_word(self._text(file, value))
        return ""

    def _hopped(self, o: Origin, file: str, scope: str, node: Node) -> Origin:
        """The origin with one more step: the expression it passed through on its way up."""
        here = (file, node.start_byte, node.end_byte)
        last = o.via[-1] if o.via else None
        if here == (o.file, o.start_byte, o.end_byte) or (last is not None and here == (last.file, last.start_byte, last.end_byte)):
            return o  # the same expression again (a wrapper's inner node, or the origin itself)
        if len(o.via) >= MAX_HOPS:
            return o if o.cut else replace(o, cut=True)
        name = self._text(file, node)[:60] if node.type in ("identifier", "attribute", "member_expression") else ""
        hop = Hop(file, node.start_byte, node.end_byte, node.start_point[0] + 1, scope, node.type, name)
        return replace(o, via=(*o.via, hop))

    def _origin(self, kind: str, file: str, scope: str, node: Node, detail: str) -> Origin:
        return Origin(kind, file, node.start_byte, node.end_byte, node.start_point[0] + 1, scope, detail)

    def _excerpt(self, file: str, node: Node) -> str:
        return " ".join(self._text(file, node).split())[:300]

    def _node(self, file: str, start: int, end: int) -> Node | None:
        pf = self.graph.parsed.get(file)
        if pf is None:
            return None
        node: Node | None = pf.root.descendant_for_byte_range(start, end)
        while node is not None and node.parent is not None and (node.parent.start_byte, node.parent.end_byte) == (start, end) and node.parent.type not in ("expression_statement", "module", "block", "program", "statement_block"):
            node = node.parent
        return node if node is not None and (node.start_byte, node.end_byte) == (start, end) else None

    def _text(self, file: str, node: Node) -> str:
        return self.graph.parsed[file].text(node)


def sink_hop(call: ExternalCall, operation: str) -> Hop:
    """The labelled call a path ends at."""
    return Hop(call.file, call.start_byte, call.end_byte, call.start_line, call.caller, "sink call", operation)


def path_steps(origin: Origin, end: Hop | None = None) -> list[dict[str, JsonValue]]:
    """The whole path as stored on an edge: the origin, every step, then where it ends."""
    start = Hop(origin.file, origin.start_byte, origin.end_byte, origin.start_line, origin.scope, origin.kind)
    steps = [start, *origin.via]
    if end is not None:
        steps.append(end)
    return [h.as_json() for h in steps]


def path_attrs(origin: Origin, end: Hop | None = None) -> dict[str, JsonValue]:
    """The edge attributes that carry a path (`path`, `path_len`, and `path_cut` when steps were dropped)."""
    steps = path_steps(origin, end)
    out: dict[str, JsonValue] = {"path": steps, "path_len": len(steps)}  # type: ignore[dict-item]
    if origin.cut:
        out["path_cut"] = True
    return out


def _walk_type(node: Node, type_: str) -> list[Node]:
    out: list[Node] = []
    stack = [node]
    while stack:
        n = stack.pop()
        if n.type == type_:
            out.append(n)
            continue
        stack.extend(n.children)
    return out
