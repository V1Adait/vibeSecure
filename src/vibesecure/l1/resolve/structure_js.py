"""What a TypeScript or JavaScript file defines and calls, from the tree-sitter syntax tree.

The same records as the Python extractor (structure.py), so the resolver treats both alike.
Functions get the repo's node ids from where they sit: `file::POST`, `file::Formatter.format`, and
for a function value inside an object literal the path of keys that holds it, so the Vercel AI SDK
tool `tools = { saveNote: tool({ execute: async () => ... }) }` gets `file::tools.saveNote.execute`.
An anonymous callback (`useEffect(() => ...)`, `.then(r => ...)`) belongs to the function that
writes it, like a Python lambda.
"""

from tree_sitter import Node

from vibesecure.l1.parse import ParsedFile
from vibesecure.l1.resolve.structure import (
    MAX_TEXT,
    Argument,
    CallSite,
    Definition,
    Expr,
    FileStructure,
    Param,
    Return,
    Store,
)
from vibesecure.l1.usage import _js_locals

FUNCTION_VALUES = ("arrow_function", "function_expression", "function", "generator_function")
NAMED_FUNCTIONS = ("function_declaration", "generator_function_declaration", "method_definition")
CLASSES = ("class_declaration", "class", "abstract_class_declaration")


def _squash(text: str) -> str:
    return "".join(text.split())[:MAX_TEXT]


def _expr(pf: ParsedFile, node: Node) -> Expr:
    return Expr(node.start_byte, node.end_byte, node.type, _squash(pf.text(node)))


def _unwrap(node: Node) -> Node:
    while node.type in ("parenthesized_expression", "await_expression", "non_null_expression", "as_expression", "satisfies_expression") and node.named_children:
        node = node.named_children[0]
    return node


def _key(pf: ParsedFile, key: Node | None) -> str | None:
    if key is None:
        return None
    text = pf.text(key).strip("'\"`")
    return text if text.replace("_", "a").replace("$", "a").isalnum() else None


def _own_name(pf: ParsedFile, node: Node) -> str | None:
    """The name a definition node gives itself, if any."""
    if node.type in NAMED_FUNCTIONS or node.type in CLASSES:
        name = node.child_by_field_name("name")
        return _key(pf, name) if name is not None else None
    if node.type in FUNCTION_VALUES:
        parent = node.parent
        if parent is not None and parent.type == "variable_declarator":
            name = parent.child_by_field_name("name")
            return pf.text(name) if name is not None and name.type == "identifier" else None
        if parent is not None and parent.type == "pair":
            return _key(pf, parent.child_by_field_name("key"))
        if parent is not None and parent.type == "assignment_expression":
            left = parent.child_by_field_name("left")
            if left is not None and left.type == "member_expression":
                return _key(pf, left.child_by_field_name("property"))
        if parent is not None and parent.type == "arguments":
            # `router.post("/login", limiter, async (req, res) => ...)`: a function handed to a call
            # whose first argument is a literal (a route, an event name) is named after both, so a
            # route's handler and its middleware are definitions of their own.
            # Functions handed to `.use(...)` (middleware) are named the same way.
            args = [a for a in parent.named_children if a.type != "comment"]
            call = parent.parent
            fn = call.child_by_field_name("function") if call is not None and call.type == "call_expression" else None
            prop = fn.child_by_field_name("property") if fn is not None and fn.type == "member_expression" else None
            is_use = prop is not None and pf.text(prop) == "use"
            if args and fn is not None and (args[0].type == "string" or is_use):
                literal = pf.text(args[0]).strip("'\"`")[:60] if args[0].type == "string" else ""
                index = next(i for i, a in enumerate(args) if a.id == node.id)
                return f"{_squash(pf.text(fn))}{' ' + literal if literal else ''}#{index}"
        name = node.child_by_field_name("name")  # `const f = function named() {}`
        return pf.text(name) if name is not None else None
    return None


def _qualname(pf: ParsedFile, node: Node) -> str | None:
    """Names of the enclosing definitions and object-literal keys, outermost first."""
    own = _own_name(pf, node)
    if own is None:
        return None
    parts = [own]
    cur = node.parent
    skip = node.parent if node.type in FUNCTION_VALUES and node.parent is not None and node.parent.type in ("variable_declarator", "pair") else None
    while cur is not None:
        if skip is not None and cur.id == skip.id:  # tree-sitter makes a new wrapper per access: compare ids
            cur = cur.parent
            continue
        name: str | None = None
        if cur.type in NAMED_FUNCTIONS or cur.type in CLASSES or cur.type in FUNCTION_VALUES:
            name = _own_name(pf, cur)
            if name is None and cur.type in FUNCTION_VALUES:
                return None  # inside an anonymous callback: the callback's owner gets the calls
        elif cur.type == "pair":
            name = _key(pf, cur.child_by_field_name("key"))
        elif cur.type == "variable_declarator":
            n = cur.child_by_field_name("name")
            name = pf.text(n) if n is not None and n.type == "identifier" else None
        if name:
            parts.append(name)
        cur = cur.parent
    return ".".join(reversed(parts))


def _params(pf: ParsedFile, node: Node) -> tuple[Param, ...]:
    params = node.child_by_field_name("parameters") or node.child_by_field_name("parameter")
    if params is None:
        return ()
    if params.type == "identifier":  # `x => ...`
        return (Param(pf.text(params), "pos"),)
    out: list[Param] = []
    for i, p in enumerate(c for c in params.named_children if c.type != "comment"):
        target = p.child_by_field_name("pattern") or p.child_by_field_name("left") or p
        if target.type == "identifier":
            out.append(Param(pf.text(target), "pos"))
        elif p.type == "rest_pattern" or target.type == "rest_pattern":
            ident = next((c for c in target.named_children if c.type == "identifier"), None)
            out.append(Param(pf.text(ident) if ident is not None else f"_rest{i}", "var"))
        else:
            out.append(Param(f"_destructured{i}", "pos"))  # `({ text }) => ...`: keeps the position
    return tuple(out)


def _arguments(pf: ParsedFile, call: Node) -> tuple[Argument, ...]:
    args = call.child_by_field_name("arguments")
    if args is None:
        return ()
    if args.type == "template_string":  # a tagged template: sql`...`
        return (Argument(None, _expr(pf, args)),)
    out: list[Argument] = []
    for a in args.named_children:
        if a.type == "comment":
            continue
        if a.type == "spread_element":
            out.append(Argument("*", _expr(pf, a)))
        else:
            out.append(Argument(None, _expr(pf, _unwrap(a))))
    return tuple(out)


def _options(pf: ParsedFile, call: Node) -> tuple[Argument, ...]:
    """The properties of the first object literal among a call's arguments, by key."""
    args = call.child_by_field_name("arguments")
    if args is None or args.type == "template_string":
        return ()
    obj = next((u for a in args.named_children if a.type != "comment" and (u := _unwrap(a)).type == "object"), None)
    if obj is None:
        return ()
    out: list[Argument] = []
    for prop in obj.named_children:
        if prop.type == "pair":
            key, value = _key(pf, prop.child_by_field_name("key")), prop.child_by_field_name("value")
            if key is not None and value is not None:
                out.append(Argument(key, _expr(pf, _unwrap(value))))
        elif prop.type == "shorthand_property_identifier":
            out.append(Argument(pf.text(prop), _expr(pf, prop)))
        elif prop.type == "method_definition":  # `{ execute(args) { ... } }`
            key = _key(pf, prop.child_by_field_name("name"))
            if key is not None:
                out.append(Argument(key, _expr(pf, prop)))
    return tuple(out)


def js_structure(pf: ParsedFile) -> FileStructure:
    file = pf.path
    module_id = f"{file}::<module>"
    lines = pf.source.count(b"\n") + 1
    definitions = [Definition(module_id, file, "<module>", "module", None, "<module>", 1, lines, 0, len(pf.source))]
    calls: list[CallSite] = []
    stores: list[Store] = []
    returns: list[Return] = []
    local_names: dict[str, frozenset[str]] = {}
    seen: set[str] = {module_id}

    stack: list[tuple[Node, str, bool]] = [(pf.root, module_id, False)]
    while stack:
        node, scope, in_class = stack.pop()
        child_scope, child_in_class = scope, in_class
        t = node.type
        if t in NAMED_FUNCTIONS or t in CLASSES or t in FUNCTION_VALUES:
            qual = _qualname(pf, node)
            if qual is not None:
                did = f"{file}::{qual}"
                is_class = t in CLASSES
                if did in seen and "#" in qual:  # two `app.use((req, res, next) => ...)` in one file
                    n = 2
                    while f"{did}~{n}" in seen:
                        n += 1
                    did, qual = f"{did}~{n}", f"{qual}~{n}"
                if did not in seen:
                    seen.add(did)
                    definitions.append(Definition(
                        did, file, qual, "class" if is_class else "function", scope, qual.rsplit(".", 1)[-1],
                        node.start_point[0] + 1, node.end_point[0] + 1, node.start_byte, node.end_byte,
                        params=() if is_class else _params(pf, node),
                        is_method=t == "method_definition" and in_class,
                        is_static=any(c.type == "static" for c in node.children),
                    ))  # fmt: skip
                    if not is_class:
                        local_names[did] = frozenset(_js_locals(pf, node))
                child_scope, child_in_class = did, is_class
                if t == "arrow_function":  # `() => expr` returns expr
                    body = node.child_by_field_name("body")
                    if body is not None and body.type != "statement_block":
                        returns.append(Return(did, _expr(pf, _unwrap(body))))
        elif t in ("call_expression", "new_expression"):
            fn = node.child_by_field_name("function") or node.child_by_field_name("constructor")
            if fn is not None:
                callee = _unwrap(fn)
                name: str | None = None
                base: Expr | None = None
                if callee.type == "identifier":
                    name = pf.text(callee)
                elif callee.type == "member_expression":
                    prop, obj = callee.child_by_field_name("property"), callee.child_by_field_name("object")
                    name = pf.text(prop) if prop is not None else None
                    base = _expr(pf, _unwrap(obj)) if obj is not None else None
                elif callee.type == "subscript_expression":
                    obj = callee.child_by_field_name("object")
                    base = _expr(pf, _unwrap(obj)) if obj is not None else None
                calls.append(CallSite(
                    file, scope, node.start_point[0] + 1, node.end_point[0] + 1, node.start_byte, node.end_byte,
                    _expr(pf, callee), name, base, _arguments(pf, node), construct=t == "new_expression", options=_options(pf, node),
                ))  # fmt: skip
        elif t == "variable_declarator":
            left, value = node.child_by_field_name("name"), node.child_by_field_name("value")
            if left is not None and value is not None:
                _store(pf, left, _unwrap(value), scope, in_class, stores)
        elif t == "assignment_expression":
            left, value = node.child_by_field_name("left"), node.child_by_field_name("right")
            if left is not None and value is not None:
                _store(pf, left, _unwrap(value), scope, in_class, stores)
        elif t == "for_in_statement":  # `for (const m of messages)`: m holds what messages holds
            left, value = node.child_by_field_name("left"), node.child_by_field_name("right")
            if left is not None and value is not None:
                _store(pf, left, _unwrap(value), scope, in_class, stores)
        elif t == "return_statement":
            value = next((c for c in node.named_children if c.type != "comment"), None)
            if value is not None:
                returns.append(Return(scope, _expr(pf, _unwrap(value))))
        for child in reversed(node.children):
            stack.append((child, child_scope, child_in_class))
    return FileStructure(file, definitions, calls, stores, returns, local_names)


def _store(pf: ParsedFile, left: Node, value: Node, scope: str, in_class: bool, out: list[Store]) -> None:
    if left.type == "identifier":
        out.append(Store(pf.path, scope, _expr(pf, left), "name", pf.text(left), None, _expr(pf, value), (), in_class))
    elif left.type == "member_expression":
        prop, obj = left.child_by_field_name("property"), left.child_by_field_name("object")
        if prop is not None and obj is not None:
            out.append(Store(pf.path, scope, _expr(pf, left), "attribute", pf.text(prop), _expr(pf, _unwrap(obj)), _expr(pf, value), (), in_class))
    elif left.type in ("object_pattern", "array_pattern"):
        # `const { data } = await query`: each name holds part of the value (which part is not tracked)
        for child in left.named_children:
            target = child.child_by_field_name("value") if child.type == "pair_pattern" else child
            if target is not None and target.type in ("identifier", "shorthand_property_identifier_pattern"):
                out.append(Store(pf.path, scope, _expr(pf, target), "name", pf.text(target), None, _expr(pf, value), (), in_class))
