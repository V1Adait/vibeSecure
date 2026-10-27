"""What a Python file defines and calls, from the tree-sitter syntax tree alone.

Every function, method and class gets the repo's node id (`file::Class.method`, `file::<module>`
for top-level code). Each call is recorded with its caller, callee expression and arguments, and
so are the facts the in-house resolution needs: values a function returns, values stored into
names, attributes and subscripts, and the elements of container literals.

A lambda belongs to the function that writes it: its calls are that function's calls. Decorators
run where the decorated definition sits, so they belong to the enclosing scope.
"""

from dataclasses import dataclass

from tree_sitter import Node

from vibesecure.l1.parse import ParsedFile
from vibesecure.l1.usage import symbol_of

MAX_TEXT = 200


@dataclass(frozen=True, slots=True)
class Param:
    name: str
    kind: str  # "pos", "kwonly", "var" (*args), "kwvar" (**kwargs)


@dataclass(frozen=True, slots=True)
class Definition:
    id: str
    file: str
    qualname: str  # "<module>" for the file itself
    kind: str  # "module", "class", "function"
    parent: str | None
    name: str
    start_line: int
    end_line: int
    start_byte: int
    end_byte: int
    params: tuple[Param, ...] = ()
    is_method: bool = False
    is_static: bool = False
    decorators: tuple[str, ...] = ()
    decorator_exprs: tuple["Expr", ...] = ()
    bases: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class Expr:
    """An expression we may need to follow: its span, syntax type and (capped) text."""

    start_byte: int
    end_byte: int
    type: str
    text: str


@dataclass(frozen=True, slots=True)
class Argument:
    keyword: str | None  # `gate=` -> "gate"; None for positional; "*" and "**" for unpacking
    value: Expr


@dataclass(frozen=True, slots=True)
class CallSite:
    file: str
    caller: str
    start_line: int
    end_line: int
    start_byte: int
    end_byte: int
    callee: Expr
    callee_name: str | None  # `f` in `f()`, `get` in `x.registry.get()`
    callee_base: Expr | None  # `x.registry` in `x.registry.get()`, the container in `T[k]()`
    arguments: tuple[Argument, ...]
    decorator: bool = False  # `@d` applied to a definition: the call `d(f)`, made by us
    construct: bool = False  # `new X(...)` in TypeScript/JavaScript
    # TypeScript/JavaScript: the properties of the first object literal among the arguments
    # (`streamText({ system, messages })`), the way SDKs there take their keyword arguments.
    options: tuple[Argument, ...] = ()

    def named(self, name: str) -> Argument | None:
        """The argument called `name`: a keyword argument, or a property of the options object."""
        return next((a for a in (*self.arguments, *self.options) if a.keyword == name), None)

    @property
    def key(self) -> tuple[str, int, bool]:
        # No two real calls in a file end at the same byte; a decorator application shares its
        # span with the decorator expression, so it is told apart by the flag.
        return self.file, self.end_byte, self.decorator


@dataclass(frozen=True, slots=True)
class Store:
    """`target = value` (also `target: T = value`, `target += value`)."""

    file: str
    scope: str
    target: Expr
    target_kind: str  # "name", "attribute", "subscript"
    target_name: str  # the name, the attribute name, or the subscripted container's text
    target_base: Expr | None  # `obj` in `obj.attr = v`, the container in `c[k] = v`
    value: Expr
    elements: tuple[Expr, ...]  # values inside a list/tuple/set/dict literal on the right
    in_class_body: bool
    iteration: bool = False  # `for target in value`: the target holds the value's elements


@dataclass(frozen=True, slots=True)
class Return:
    scope: str
    value: Expr
    kind: str = "return"  # "return", or "yield" for a generator's values


@dataclass
class FileStructure:
    file: str
    definitions: list[Definition]
    calls: list[CallSite]
    stores: list[Store]
    returns: list[Return]
    # local names a function binds (parameters, assignments, nested defs): {definition id: names}
    locals: dict[str, frozenset[str]]


def _squash(text: str) -> str:
    return "".join(text.split())[:MAX_TEXT]


def _expr(pf: ParsedFile, node: Node) -> Expr:
    return Expr(node.start_byte, node.end_byte, node.type, _squash(pf.text(node)))


def _unwrap(node: Node) -> Node:
    while node.type in ("parenthesized_expression", "await") and node.named_children:
        node = node.named_children[0]
    return node


def _params(pf: ParsedFile, params: Node | None) -> tuple[Param, ...]:
    if params is None:
        return ()
    out: list[Param] = []
    kwonly = False
    for p in params.named_children:
        t = p.type
        if t == "keyword_separator":
            kwonly = True
            continue
        if t == "positional_separator":
            continue
        if t == "identifier":
            out.append(Param(pf.text(p), "kwonly" if kwonly else "pos"))
        elif t in ("default_parameter", "typed_default_parameter"):
            name = p.child_by_field_name("name")
            if name is not None:
                out.append(Param(pf.text(name), "kwonly" if kwonly else "pos"))
        elif t == "typed_parameter":
            inner = next((c for c in p.named_children if c.type in ("identifier", "list_splat_pattern", "dictionary_splat_pattern")), None)
            if inner is None:
                continue
            if inner.type == "identifier":
                out.append(Param(pf.text(inner), "kwonly" if kwonly else "pos"))
            else:
                ident = next((c for c in inner.named_children if c.type == "identifier"), None)
                if ident is not None:
                    star = inner.type == "list_splat_pattern"
                    out.append(Param(pf.text(ident), "var" if star else "kwvar"))
                    kwonly = kwonly or star
        elif t in ("list_splat_pattern", "dictionary_splat_pattern"):
            ident = next((c for c in p.named_children if c.type == "identifier"), None)
            if ident is not None:
                star = t == "list_splat_pattern"
                out.append(Param(pf.text(ident), "var" if star else "kwvar"))
                kwonly = kwonly or star
    return tuple(out)


def _arguments(pf: ParsedFile, call: Node) -> tuple[Argument, ...]:
    args = call.child_by_field_name("arguments")
    if args is None or args.type != "argument_list":
        return ()
    out: list[Argument] = []
    for a in args.named_children:
        if a.type == "keyword_argument":
            name, value = a.child_by_field_name("name"), a.child_by_field_name("value")
            if name is not None and value is not None:
                out.append(Argument(pf.text(name), _expr(pf, _unwrap(value))))
        elif a.type == "list_splat":
            out.append(Argument("*", _expr(pf, a)))
        elif a.type == "dictionary_splat":
            out.append(Argument("**", _expr(pf, a)))
        elif a.type != "comment":
            out.append(Argument(None, _expr(pf, _unwrap(a))))
    return tuple(out)


_CONTAINERS = ("list", "tuple", "set", "dictionary", "expression_list")


def _elements(pf: ParsedFile, node: Node) -> tuple[Expr, ...]:
    node = _unwrap(node)
    if node.type not in _CONTAINERS:
        return ()
    out: list[Expr] = []
    for child in node.named_children:
        if child.type == "pair":
            value = child.child_by_field_name("value")
            if value is not None:
                out.append(_expr(pf, _unwrap(value)))
        elif child.type not in ("comment", "dictionary_splat", "list_splat"):
            out.append(_expr(pf, _unwrap(child)))
    return tuple(out)


def _bound_names(pf: ParsedFile, fn: Node) -> frozenset[str]:
    """Names a function binds in its own scope (parameters, assignment targets, nested defs)."""
    names: set[str] = set()
    params = fn.child_by_field_name("parameters")
    if params is not None:
        for p in _params(pf, params):
            names.add(p.name)
        if fn.type == "lambda":
            for c in params.named_children:
                if c.type == "identifier":
                    names.add(pf.text(c))
    body = fn.child_by_field_name("body")
    stack = [body] if body is not None else []
    nonlocal_names: set[str] = set()
    while stack:
        node = stack.pop()
        for child in node.named_children:
            if child.type in ("function_definition", "class_definition"):
                name = child.child_by_field_name("name")
                if name is not None:
                    names.add(pf.text(name))
                continue
            if child.type == "lambda":
                continue
            if child.type in ("assignment", "augmented_assignment", "for_statement", "for_in_clause"):
                left = child.child_by_field_name("left")
                if left is not None:
                    _target_names(pf, left, names)
            elif child.type in ("as_pattern",):
                alias = child.child_by_field_name("alias")
                if alias is not None:
                    _target_names(pf, alias, names)
            elif child.type == "named_expression":
                name = child.child_by_field_name("name")
                if name is not None:
                    names.add(pf.text(name))
            elif child.type in ("global_statement", "nonlocal_statement"):
                nonlocal_names.update(pf.text(i) for i in child.named_children if i.type == "identifier")
            elif child.type in ("import_statement", "import_from_statement"):
                for i in child.named_children:
                    if i.type == "dotted_name" and i.parent is child and child.type == "import_statement":
                        names.add(pf.text(i).split(".")[0])
                    elif i.type == "aliased_import":
                        alias = i.child_by_field_name("alias")
                        if alias is not None:
                            names.add(pf.text(alias))
                    elif i.type == "dotted_name" and child.type == "import_from_statement" and i != child.child_by_field_name("module_name"):
                        names.add(pf.text(i).split(".")[-1])
            stack.append(child)
    return frozenset(names - nonlocal_names)


def _target_names(pf: ParsedFile, target: Node, out: set[str]) -> None:
    if target.type == "identifier":
        out.add(pf.text(target))
    elif target.type in ("pattern_list", "tuple_pattern", "list_pattern", "list_splat_pattern", "parenthesized_expression", "expression_list", "tuple", "list"):
        for child in target.named_children:
            _target_names(pf, child, out)


def _decorators(pf: ParsedFile, definition: Node) -> tuple[Expr, ...]:
    parent = definition.parent
    if parent is None or parent.type != "decorated_definition":
        return ()
    out: list[Expr] = []
    for d in parent.named_children:
        if d.type == "decorator":
            inner = next((c for c in d.named_children if c.type != "comment"), None)
            if inner is not None:
                out.append(_expr(pf, _unwrap(inner)))
    return tuple(out)


def python_structure(pf: ParsedFile) -> FileStructure:
    file = pf.path
    module_id = f"{file}::<module>"
    lines = pf.source.count(b"\n") + 1
    definitions = [Definition(module_id, file, "<module>", "module", None, "<module>", 1, lines, 0, len(pf.source))]
    by_node: dict[int, str] = {}  # tree-sitter node id of a def/class -> definition id
    calls: list[CallSite] = []
    stores: list[Store] = []
    returns: list[Return] = []
    local_names: dict[str, frozenset[str]] = {}
    seen_ids: set[str] = {module_id}

    # Depth-first walk carrying the id of the innermost function/class (lambdas do not open one).
    stack: list[tuple[Node, str, bool]] = [(pf.root, module_id, False)]
    while stack:
        node, scope, in_class = stack.pop()
        child_scope, child_in_class = scope, in_class
        t = node.type
        if t in ("function_definition", "class_definition"):
            name_node = node.child_by_field_name("name")
            if name_node is not None:
                qual = symbol_of(pf, name_node)
                did = f"{file}::{qual}"
                decorator_exprs = _decorators(pf, node)
                decorators = tuple(e.text for e in decorator_exprs)
                if did not in seen_ids:
                    seen_ids.add(did)
                    if t == "function_definition":
                        definitions.append(Definition(
                            did, file, qual, "function", scope, pf.text(name_node),
                            node.start_point[0] + 1, node.end_point[0] + 1, node.start_byte, node.end_byte,
                            params=_params(pf, node.child_by_field_name("parameters")),
                            is_method=in_class, is_static="staticmethod" in decorators,
                            decorators=decorators, decorator_exprs=decorator_exprs,
                        ))  # fmt: skip
                        local_names[did] = _bound_names(pf, node)
                    else:
                        supers = node.child_by_field_name("superclasses")
                        bases = tuple(_squash(pf.text(b)) for b in supers.named_children if b.type != "keyword_argument") if supers is not None else ()
                        definitions.append(Definition(
                            did, file, qual, "class", scope, pf.text(name_node),
                            node.start_point[0] + 1, node.end_point[0] + 1, node.start_byte, node.end_byte,
                            decorators=decorators, decorator_exprs=decorator_exprs, bases=bases,
                        ))  # fmt: skip
                by_node[node.id] = did
                child_scope, child_in_class = did, t == "class_definition"
        elif t == "call":
            fn = node.child_by_field_name("function")
            if fn is not None:
                callee = _unwrap(fn)
                name: str | None = None
                base: Expr | None = None
                if callee.type == "identifier":
                    name = pf.text(callee)
                elif callee.type == "attribute":
                    attr, obj = callee.child_by_field_name("attribute"), callee.child_by_field_name("object")
                    name = pf.text(attr) if attr is not None else None
                    base = _expr(pf, _unwrap(obj)) if obj is not None else None
                elif callee.type == "subscript":
                    value = callee.child_by_field_name("value")
                    base = _expr(pf, _unwrap(value)) if value is not None else None
                calls.append(CallSite(
                    file, scope, node.start_point[0] + 1, node.end_point[0] + 1, node.start_byte, node.end_byte,
                    _expr(pf, callee), name, base, _arguments(pf, node),
                ))  # fmt: skip
        elif t in ("assignment", "augmented_assignment"):
            _stores(pf, node, scope, in_class, stores)
        elif t == "return_statement":
            value = next((c for c in node.named_children if c.type != "comment"), None)
            if value is not None:
                returns.append(Return(scope, _expr(pf, _unwrap(value))))
        elif t == "yield":
            value = next((c for c in node.named_children if c.type != "comment"), None)
            if value is not None:
                returns.append(Return(scope, _expr(pf, _unwrap(value)), "yield"))
        elif t == "for_statement":
            left, right = node.child_by_field_name("left"), node.child_by_field_name("right")
            if left is not None and right is not None and _unwrap(left).type == "identifier":
                target = _unwrap(left)
                stores.append(Store(pf.path, scope, _expr(pf, target), "name", pf.text(target), None,
                                    _expr(pf, _unwrap(right)), (), in_class, iteration=True))  # fmt: skip
        for child in reversed(node.children):
            stack.append((child, child_scope, child_in_class))
    return FileStructure(file, definitions, calls, stores, returns, local_names)


def _stores(pf: ParsedFile, node: Node, scope: str, in_class: bool, out: list[Store]) -> None:
    left, right = node.child_by_field_name("left"), node.child_by_field_name("right")
    if left is None or right is None:
        return
    while right.type == "assignment":  # a = b = value
        inner_left = right.child_by_field_name("left")
        if inner_left is not None:
            _stores_one(pf, inner_left, _value_of_chain(right), scope, in_class, out)
        nxt = right.child_by_field_name("right")
        if nxt is None:
            return
        right = nxt
    _stores_one(pf, left, right, scope, in_class, out)


def _value_of_chain(node: Node) -> Node:
    while node.type == "assignment":
        nxt = node.child_by_field_name("right")
        if nxt is None:
            break
        node = nxt
    return node


def _stores_one(pf: ParsedFile, left: Node, right: Node, scope: str, in_class: bool, out: list[Store]) -> None:
    value = _unwrap(right)
    left = _unwrap(left)
    if left.type in ("pattern_list", "tuple_pattern", "list_pattern", "expression_list", "tuple"):
        # `summary, stored = load_history(...)`: each target gets a part of the value. Which part
        # is not tracked; the whole value is recorded as where each target's content came from.
        for target in left.named_children:
            if _unwrap(target).type in ("identifier", "attribute", "subscript"):
                _stores_one(pf, target, right, scope, in_class, out)
        return
    if left.type == "identifier":
        kind, name, base = "name", pf.text(left), None
    elif left.type == "attribute":
        attr, obj = left.child_by_field_name("attribute"), left.child_by_field_name("object")
        if attr is None or obj is None:
            return
        kind, name, base = "attribute", pf.text(attr), _expr(pf, _unwrap(obj))
    elif left.type == "subscript":
        container = left.child_by_field_name("value")
        if container is None:
            return
        kind, name, base = "subscript", _squash(pf.text(container)), _expr(pf, _unwrap(container))
    else:
        return
    out.append(Store(pf.path, scope, _expr(pf, left), kind, name, base, _expr(pf, value), _elements(pf, value), in_class))
