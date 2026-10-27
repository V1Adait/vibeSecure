"""The TypeScript/JavaScript half of content tracing (content.py has the shared machinery).

Same questions as for Python, asked of the other grammar: template strings and `+` build text, a
destructured parameter takes the property of the object a caller passes, a callback parameter
(`messages.map((m) => m.content)`) carries what the receiver carries, and `this.field` is what the
class stores into it.
"""

from typing import TYPE_CHECKING

from tree_sitter import Node

from vibesecure.l1.harness.content import Origin, _Budget  # noqa: F401  (re-exported for typing)
from vibesecure.l1.resolve.structure import Definition

if TYPE_CHECKING:
    from vibesecure.l1.harness.content import ContentTracer

Active = set[tuple[str, int, int, str]]
PASS_THROUGH = ("parenthesized_expression", "await_expression", "as_expression", "satisfies_expression", "non_null_expression", "spread_element")
CONCAT = ("+", "??", "||", "&&")
FUNCTION_VALUES = ("arrow_function", "function_expression", "function", "generator_function")


def rules(t: "ContentTracer", file: str, scope: str, node: Node, depth: int, active: Active, budget: "_Budget") -> set[Origin]:
    ty = node.type

    def each(nodes: list[Node]) -> set[Origin]:
        return t._each(file, scope, nodes, depth, active, budget)

    if ty == "string":
        return {t._origin("text", file, scope, node, t._excerpt(file, node))}
    if ty == "template_string":
        subs = [c.named_children[0] for c in node.named_children if c.type == "template_substitution" and c.named_children]
        return {t._origin("text", file, scope, node, t._excerpt(file, node))} | each(subs)
    if ty in PASS_THROUGH:
        return each(node.named_children[:1])
    if ty == "binary_expression":
        op = node.child_by_field_name("operator")
        if op is None or t._text(file, op) not in CONCAT:
            return set()
        return each([c for c in (node.child_by_field_name("left"), node.child_by_field_name("right")) if c is not None])
    if ty == "ternary_expression":
        return each([c for c in (node.child_by_field_name("consequence"), node.child_by_field_name("alternative")) if c is not None])
    if ty == "sequence_expression":
        return each(node.named_children[-1:])
    if ty == "array":
        return each(list(node.named_children))
    if ty == "object":
        values: list[Node] = []
        for p in node.named_children:
            if p.type == "pair" and (v := p.child_by_field_name("value")) is not None:
                values.append(v)
            elif p.type in ("shorthand_property_identifier", "spread_element"):
                values.append(p)
        return each(values)
    if ty in ("call_expression", "new_expression"):
        return t._call(file, scope, node, depth, active, budget)
    if ty in ("identifier", "shorthand_property_identifier"):
        return t._name(file, scope, t._text(file, node), node, depth, active, budget)
    if ty == "member_expression":
        return _member(t, file, scope, node, depth, active, budget)
    if ty == "subscript_expression":
        obj = node.child_by_field_name("object")
        return each([obj]) if obj is not None else set()
    if ty in FUNCTION_VALUES:  # a callback given to a call: `rows.map((r) => ...)` yields what it returns
        return each(_returned(node))
    return set()


def _returned(func: Node) -> list[Node]:
    body = func.child_by_field_name("body")
    if body is None:
        return []
    if body.type != "statement_block":
        return [body]
    out: list[Node] = []
    stack = list(body.children)
    while stack:
        n = stack.pop()
        if n.type in (*FUNCTION_VALUES, "function_declaration", "class_declaration", "class"):
            continue
        if n.type == "return_statement" and n.named_children:
            out.append(n.named_children[0])
        stack.extend(n.children)
    return out


# ------------------------------------------------------------------------------------ members


def _member(t: "ContentTracer", file: str, scope: str, node: Node, depth: int, active: Active, budget: "_Budget") -> set[Origin]:
    obj, prop = node.child_by_field_name("object"), node.child_by_field_name("property")
    if obj is None or prop is None:
        return set()
    if obj.type == "this":
        found = _this_field(t, file, scope, t._text(file, prop), depth, active, budget)
        return found or {t._origin("field", file, scope, node, t._text(file, node)[:120])}
    base = t._trace(file, scope, obj, depth + 1, active, budget)
    return base or {t._origin("field", file, scope, node, t._text(file, node)[:120])}


def _this_field(t: "ContentTracer", file: str, scope: str, attr: str, depth: int, active: Active, budget: "_Budget") -> set[Origin]:
    """What the class stores into `this.attr`, anywhere in it or its relatives."""
    d = t.defs.get(scope)
    while d is not None and d.kind != "class":
        d = t.defs.get(d.parent) if d.parent else None
    if d is None:
        return set()
    classes = t.ix.related_classes(d.id) | {d.id}
    out: set[Origin] = set()
    for s in t.ix.stores_by_name.get(attr, ()):
        owner = t.defs.get(s.scope)
        while owner is not None and owner.kind != "class":
            owner = t.defs.get(owner.parent) if owner.parent else None
        if s.target_kind == "attribute" and s.target_base is not None and s.target_base.text == "this" and owner is not None and owner.id in classes:
            value = t._node(s.file, s.value.start_byte, s.value.end_byte)
            if value is not None:
                out |= t._trace(s.file, s.scope, value, depth + 1, active, budget)
    return out


# --------------------------------------------------------------------------------- parameters


def _formal_params(func_node: Node) -> list[Node]:
    params = func_node.child_by_field_name("parameters")
    if params is None:
        return []
    return [p for p in params.named_children if p.type != "comment"]


def _pattern_binding(t: "ContentTracer", file: str, pattern: Node, name: str) -> tuple[bool, str | None]:
    """(binds, property key) for `{ text }`, `{ text: name }`, `{ name = 1 }`; array patterns bind without a key."""
    if pattern.type == "array_pattern":
        return any(t._text(file, c) == name for c in pattern.named_children if c.type == "identifier"), None
    if pattern.type != "object_pattern":
        return False, None
    for c in pattern.named_children:
        if c.type in ("shorthand_property_identifier_pattern", "object_assignment_pattern") and t._text(file, c.named_children[0] if c.named_children else c) == name:
            return True, name
        if c.type == "pair_pattern":
            value, key = c.child_by_field_name("value"), c.child_by_field_name("key")
            if value is not None and key is not None:
                local = value.child_by_field_name("left") if value.type == "assignment_pattern" and value.child_by_field_name("left") else value
                if local is not None and t._text(file, local) == name:
                    return True, t._text(file, key).strip("'\"`")
    return False, None


def destructured(t: "ContentTracer", func: Definition, name: str) -> tuple[int, str | None] | None:
    """(parameter position, property key) when `name` is bound by destructuring a parameter."""
    node = t._node(func.file, func.start_byte, func.end_byte)
    if node is None:
        return None
    for i, p in enumerate(_formal_params(node)):
        pattern = p.child_by_field_name("pattern") or p
        binds, key = _pattern_binding(t, func.file, pattern, name)
        if binds:
            return i, key
    return None


def _property(t: "ContentTracer", file: str, obj: Node, key: str) -> Node | None:
    for p in obj.named_children:
        if p.type == "pair":
            k = p.child_by_field_name("key")
            if k is not None and t._text(file, k).strip("'\"`") == key:
                return p.child_by_field_name("value")
        elif p.type == "shorthand_property_identifier" and t._text(file, p) == key:
            return p
    return None


def destructured_param(t: "ContentTracer", func: Definition, name: str, at: tuple[int, str | None], depth: int, active: Active, budget: "_Budget") -> set[Origin]:
    memo_key = (func.id, f"{name}@{at[0]}:{at[1]}")
    if memo_key in t._param_memo:
        return set(t._param_memo[memo_key])
    cuts = budget.cuts
    found = _destructured_param(t, func, name, at, depth, active, budget)
    if budget.cuts == cuts:
        t._param_memo[memo_key] = frozenset(found)
    return found


def _destructured_param(t: "ContentTracer", func: Definition, name: str, at: tuple[int, str | None], depth: int, active: Active, budget: "_Budget") -> set[Origin]:
    index, key = at
    sites = t.ix.incoming.get(func.id, [])
    if not sites:
        return {Origin("parameter", func.file, func.start_byte, func.start_byte, func.start_line, func.id, f"{func.id}:{name}")}
    out: set[Origin] = set()
    for site, _bound in sites:
        plain = [a for a in site.arguments if a.keyword is None]
        if index >= len(plain):
            continue
        arg = plain[index]
        an = t._node(site.file, arg.value.start_byte, arg.value.end_byte)
        if an is None:
            continue
        target: Node | None = an
        if key is not None and an.type == "object":
            target = _property(t, site.file, an, key)  # `run({ text: x })` gives `text` the value of x
        if target is not None:
            out |= t._trace(site.file, site.caller, target, depth + 1, active, budget)
    return out


def _param_names(t: "ContentTracer", file: str, func: Node) -> list[str]:
    """Names of the plain (identifier) parameters of a function value, in order; "" for a pattern."""
    params = func.child_by_field_name("parameters") or func.child_by_field_name("parameter")
    if params is not None and params.type == "identifier":
        return [t._text(file, params)]
    out: list[str] = []
    for p in _formal_params(func):
        ident = p.child_by_field_name("pattern") or p
        out.append(t._text(file, ident) if ident.type == "identifier" else "")
    return out


def callback_source(t: "ContentTracer", file: str, node: Node, name: str) -> Node | None:
    """For a name that is the first parameter of an inline callback handed to a method call
    (`rows.map((r) => ...)`), the receiver of that call: the callback sees its elements."""
    cur = node.parent
    while cur is not None:
        if cur.type in FUNCTION_VALUES:
            names = _param_names(t, file, cur)
            if name in names:
                if names.index(name) != 0:
                    return None  # an index or an accumulator
                args = cur.parent
                call = args.parent if args is not None and args.type == "arguments" else None
                fn = call.child_by_field_name("function") if call is not None and call.type == "call_expression" else None
                if fn is not None and fn.type == "member_expression":
                    return fn.child_by_field_name("object")
                return None
        cur = cur.parent
    return None
