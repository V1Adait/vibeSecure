"""Find where each imported name is used.

An import only matters if the code uses it. For every binding this module records the use sites,
and also follows one level of instances: `llm = ChatModel(...)` makes `llm.invoke(...)` a use of
the same package. It understands enough scoping to ignore a parameter or local variable that
merely shares a name with an import.

This is syntactic, not type inference: it errs toward missing a use (the model labelling step
reads whole functions and covers what static tracking cannot) rather than inventing one.
"""

from collections import defaultdict
from dataclasses import dataclass
from typing import Literal

from tree_sitter import Node

from vibesecure.l1.imports import RawImport
from vibesecure.l1.parse import JS_FAMILY, ParsedFile, ancestors, walk
from vibesecure.schema.evidence import Frozen

UseKind = Literal[
    "call", "subclass", "decorator", "annotation", "argument", "assign", "attribute", "reference"
]


class UseSite(Frozen):
    file: str
    binding: int  # index into the file's import list
    name: str  # the identifier as written ("llm", "np")
    kind: UseKind
    via: Literal["direct", "instance"]
    chain: str | None  # "client.chat.completions.create" when the name is the base of a chain
    symbol: str  # enclosing function/class, "<module>" at top level
    start_line: int
    end_line: int
    start_byte: int
    end_byte: int


_PY_FUNCTIONS = ("function_definition", "lambda")
_JS_FUNCTIONS = (
    "function_declaration", "function_expression", "function", "arrow_function",
    "method_definition", "generator_function_declaration", "generator_function",
)  # fmt: skip


@dataclass
class _Scope:
    node: Node
    names: set[str]


def _text(pf: ParsedFile, node: Node) -> str:
    return pf.source[node.start_byte : node.end_byte].decode("utf-8", errors="replace")


def _squash(text: str) -> str:
    return "".join(text.split())


def symbol_of(pf: ParsedFile, node: Node) -> str:
    parts: list[str] = []
    for parent in ancestors(node):
        if parent.type in ("function_definition", "class_definition", "function_declaration",
                           "class_declaration", "method_definition", "generator_function_declaration"):  # fmt: skip
            name = parent.child_by_field_name("name")
            if name is not None:
                parts.append(_text(pf, name))
        elif parent.type in ("variable_declarator",):
            name = parent.child_by_field_name("name")
            value = parent.child_by_field_name("value")
            if name is not None and value is not None and value.type in _JS_FUNCTIONS:
                parts.append(_text(pf, name))
    return ".".join(reversed(parts)) or "<module>"


# ------------------------------------------------------------------------------------ local names


def _py_target_names(pf: ParsedFile, target: Node, out: set[str]) -> None:
    if target.type == "identifier":
        out.add(_text(pf, target))
    elif target.type in ("pattern_list", "tuple_pattern", "list_pattern", "list_splat_pattern", "parenthesized_expression"):
        for child in target.children:
            _py_target_names(pf, child, out)


def _py_locals(pf: ParsedFile, fn: Node) -> set[str]:
    """Names a function binds itself: parameters and assignment-like targets in its own body."""
    names: set[str] = set()
    params = fn.child_by_field_name("parameters")
    if params is not None:
        for p in params.children:
            if p.type == "identifier":
                names.add(_text(pf, p))
            elif p.type in ("typed_parameter", "list_splat_pattern", "dictionary_splat_pattern"):
                ident = next((c for c in p.children if c.type == "identifier"), None)
                if ident is not None:
                    names.add(_text(pf, ident))
            elif p.type in ("default_parameter", "typed_default_parameter"):
                ident = p.child_by_field_name("name")
                if ident is not None:
                    names.add(_text(pf, ident))
    body = fn.child_by_field_name("body")
    declared_global: set[str] = set()
    if body is None:
        return names
    stack = [body]
    while stack:
        node = stack.pop()
        for child in node.children:
            if child.type in _PY_FUNCTIONS or child.type == "class_definition":
                nm = child.child_by_field_name("name")
                if nm is not None:
                    names.add(_text(pf, nm))
                continue  # their bodies are their own scopes
            if child.type in ("assignment", "augmented_assignment"):
                left = child.child_by_field_name("left")
                if left is not None:
                    _py_target_names(pf, left, names)
            elif child.type == "for_statement":
                left = child.child_by_field_name("left")
                if left is not None:
                    _py_target_names(pf, left, names)
            elif child.type == "as_pattern":
                alias = child.child_by_field_name("alias")
                if alias is not None:
                    _py_target_names(pf, alias, names)
            elif child.type == "named_expression":
                nm = child.child_by_field_name("name")
                if nm is not None:
                    _py_target_names(pf, nm, names)
            elif child.type == "global_statement" or child.type == "nonlocal_statement":
                for ident in child.children:
                    if ident.type == "identifier":
                        declared_global.add(_text(pf, ident))
            stack.append(child)
    return names - declared_global


def _js_pattern_names(pf: ParsedFile, pattern: Node, out: set[str]) -> None:
    if pattern.type in ("identifier", "shorthand_property_identifier_pattern"):
        out.add(_text(pf, pattern))
        return
    for child in pattern.children:
        if child.type in ("identifier", "shorthand_property_identifier_pattern"):
            out.add(_text(pf, child))
        elif child.type in ("object_pattern", "array_pattern", "rest_pattern", "assignment_pattern",
                            "pair_pattern", "object_assignment_pattern"):  # fmt: skip
            _js_pattern_names(pf, child, out)


def _js_locals(pf: ParsedFile, fn: Node) -> set[str]:
    names: set[str] = set()
    for field in ("parameters", "parameter"):
        params = fn.child_by_field_name(field)
        if params is None:
            continue
        if params.type == "identifier":
            names.add(_text(pf, params))
            continue
        for p in params.children:
            if p.type == "identifier":
                names.add(_text(pf, p))
            elif p.type in ("required_parameter", "optional_parameter"):
                pat = p.child_by_field_name("pattern")
                if pat is not None:
                    _js_pattern_names(pf, pat, names)
            elif p.type in ("assignment_pattern", "rest_pattern", "object_pattern", "array_pattern"):
                _js_pattern_names(pf, p, names)
    body = fn.child_by_field_name("body")
    if body is None:
        return names
    stack = [body]
    while stack:
        node = stack.pop()
        for child in node.children:
            if child.type in _JS_FUNCTIONS or child.type in ("class_declaration", "class"):
                nm = child.child_by_field_name("name")
                if nm is not None:
                    names.add(_text(pf, nm))
                continue
            if child.type == "variable_declarator":
                nm = child.child_by_field_name("name")
                if nm is not None:
                    _js_pattern_names(pf, nm, names)
            elif child.type == "catch_clause":
                param = child.child_by_field_name("parameter")
                if param is not None:
                    _js_pattern_names(pf, param, names)
            stack.append(child)
    return names


# ------------------------------------------------------------------------------------ analysis


def _function_nodes(pf: ParsedFile) -> list[Node]:
    kinds = _PY_FUNCTIONS if pf.language == "python" else _JS_FUNCTIONS
    return [n for n in walk(pf.root) if n.type in kinds]


def _enclosing_function(node: Node, kinds: tuple[str, ...]) -> Node | None:
    for parent in ancestors(node):
        if parent.type in kinds:
            return parent
    return None


def _is_definition_py(node: Node) -> bool:
    parent = node.parent
    if parent is None:
        return False
    t = parent.type
    if t in ("parameters", "lambda_parameters", "default_parameter", "typed_default_parameter",
             "typed_parameter", "list_splat_pattern", "dictionary_splat_pattern"):  # fmt: skip
        field = parent.child_by_field_name("name")
        if t in ("default_parameter", "typed_default_parameter"):
            return field is not None and field.id == node.id
        return t != "typed_default_parameter"
    if t in ("function_definition", "class_definition"):
        name = parent.child_by_field_name("name")
        return name is not None and name.id == node.id
    if t in ("assignment", "augmented_assignment", "for_statement"):
        left = parent.child_by_field_name("left")
        return left is not None and left.id == node.id
    if t in ("pattern_list", "tuple_pattern", "list_pattern"):
        return True
    if t == "keyword_argument":
        name = parent.child_by_field_name("name")
        return name is not None and name.id == node.id
    if t == "attribute":
        attr = parent.child_by_field_name("attribute")
        return attr is not None and attr.id == node.id
    if t in ("as_pattern", "as_pattern_target"):
        return True
    if t == "global_statement" or t == "nonlocal_statement":
        return True
    if t == "named_expression":
        name = parent.child_by_field_name("name")
        return name is not None and name.id == node.id
    if t == "for_in_clause":
        left = parent.child_by_field_name("left")
        return left is not None and left.id == node.id
    if t == "except_clause":
        return False
    return False


def _is_definition_js(node: Node) -> bool:
    parent = node.parent
    if parent is None:
        return False
    t = parent.type
    if t == "variable_declarator":
        name = parent.child_by_field_name("name")
        return name is not None and name.id == node.id
    if t in ("function_declaration", "class_declaration", "function_expression",
             "generator_function_declaration", "method_definition", "class"):  # fmt: skip
        name = parent.child_by_field_name("name")
        return name is not None and name.id == node.id
    if t in ("formal_parameters", "required_parameter", "optional_parameter", "rest_pattern",
             "object_pattern", "array_pattern", "pair_pattern", "catch_clause", "assignment_pattern"):  # fmt: skip
        if t == "assignment_pattern":
            left = parent.child_by_field_name("left")
            return left is not None and left.id == node.id
        if t in ("required_parameter", "optional_parameter"):
            pat = parent.child_by_field_name("pattern")
            return pat is not None and pat.id == node.id
        return True
    if t == "arrow_function":
        param = parent.child_by_field_name("parameter")
        return param is not None and param.id == node.id
    if t in ("import_specifier", "namespace_import", "import_clause", "import_require_clause",
             "export_specifier"):  # fmt: skip
        return True
    if t == "labeled_statement":
        return True
    return False


def _in_import(node: Node) -> bool:
    return any(p.type in ("import_statement", "import_from_statement", "future_import_statement",
                          "export_statement") and p.child_by_field_name("source") is not None
               or p.type in ("import_statement", "import_from_statement", "future_import_statement")
               for p in ancestors(node))  # fmt: skip


def _in_annotation(node: Node, language: str) -> bool:
    types = ("type",) if language == "python" else ("type_annotation", "type_arguments",
                                                     "interface_declaration", "type_alias_declaration",
                                                     "extends_type_clause", "implements_clause",
                                                     "type_parameters")  # fmt: skip
    return any(p.type in types for p in ancestors(node))


def _classify(pf: ParsedFile, node: Node) -> tuple[UseKind, str | None, Node]:
    """(kind, chain, outermost chain node) for the reference `node`."""
    cur = node
    member = "attribute" if pf.language == "python" else "member_expression"
    while cur.parent is not None and cur.parent.type == member:
        obj = cur.parent.child_by_field_name("object")
        if obj is None or obj.id != cur.id:
            break
        cur = cur.parent
    chain = _squash(_text(pf, cur)) if cur.id != node.id else None
    parent = cur.parent
    if _in_annotation(node, pf.language):
        return "annotation", chain, cur
    if parent is None:
        return "reference", chain, cur
    call_types = ("call",) if pf.language == "python" else ("call_expression", "new_expression")
    if parent.type in call_types:
        fn = parent.child_by_field_name("function") or parent.child_by_field_name("constructor")
        if fn is not None and fn.id == cur.id:
            return "call", chain, cur
        return "argument", chain, cur
    if parent.type == "decorator":
        return "decorator", chain, cur
    if parent.type in ("argument_list", "arguments"):
        grand = parent.parent
        if grand is not None and grand.type == "class_definition":
            return "subclass", chain, cur
        return "argument", chain, cur
    if parent.type in ("extends_clause", "class_heritage"):
        return "subclass", chain, cur
    if parent.type in ("assignment", "variable_declarator", "assignment_expression"):
        return "assign", chain, cur
    if chain is not None:
        return "attribute", chain, cur
    return "reference", chain, cur


def _tracked_names(bindings: list[RawImport]) -> dict[str, list[int]]:
    tracked: dict[str, list[int]] = defaultdict(list)
    for index, b in enumerate(bindings):
        if b.local_name and b.form not in ("star", "side_effect", "dynamic", "reexport"):
            tracked[b.local_name].append(index)
    return tracked


def _binding_scope(pf: ParsedFile, binding: RawImport, fns: list[Node]) -> tuple[int, int]:
    """Byte range in which the binding is visible: the whole file, or the function it sits in."""
    if not binding.lazy:
        return 0, len(pf.source)
    best: Node | None = None
    for fn in fns:
        if fn.start_byte <= binding.start_byte and binding.end_byte <= fn.end_byte:
            if best is None or fn.end_byte - fn.start_byte < best.end_byte - best.start_byte:
                best = fn
    return (best.start_byte, best.end_byte) if best is not None else (0, len(pf.source))


def _derived_instances(pf: ParsedFile, nodes: list[Node], direct: list[UseSite]) -> dict[str, int]:
    """Variables assigned from a call on an imported name: {variable_text: binding index}.

    Handles `x = Client(...)`, `x = client.build(...)`, `with Client() as x`, `self.x = Client()`.
    One level only: it does not follow `y = x.child()`.
    """
    call_uses = {(u.start_byte, u.end_byte): u for u in direct if u.kind == "call"}
    found: dict[str, int] = {}
    is_py = pf.language == "python"
    for node in nodes:
        if is_py and node.type == "assignment":
            target, value = node.child_by_field_name("left"), node.child_by_field_name("right")
        elif not is_py and node.type == "variable_declarator":
            target, value = node.child_by_field_name("name"), node.child_by_field_name("value")
        elif not is_py and node.type == "assignment_expression":
            target, value = node.child_by_field_name("left"), node.child_by_field_name("right")
        else:
            continue
        if target is None or value is None:
            continue
        while value.type in ("await", "await_expression", "parenthesized_expression") and value.named_children:
            value = value.named_children[0]
        call = value
        if call.type not in (("call",) if is_py else ("call_expression", "new_expression")):
            continue
        fn = call.child_by_field_name("function") or call.child_by_field_name("constructor")
        if fn is None:
            continue
        root = fn
        member = "attribute" if is_py else "member_expression"
        while root.type == member and root.child_by_field_name("object") is not None:
            root = root.child_by_field_name("object")  # type: ignore[assignment]
        use = call_uses.get((fn.start_byte, fn.end_byte))
        if use is None:
            # the call's callee chain starts at an imported name
            for u in direct:
                if u.start_byte == root.start_byte and u.end_byte == root.end_byte:
                    use = u
                    break
        if use is None:
            continue
        if target.type in ("identifier",) or (is_py and target.type == "attribute") or (
            not is_py and target.type == "member_expression"
        ):
            found[_squash(_text(pf, target))] = use.binding
    if is_py:  # `with Client() as x`
        for node in nodes:
            if node.type == "as_pattern":
                alias = node.child_by_field_name("alias")
                inner = node.children[0] if node.children else None
                if alias is not None and inner is not None and inner.type == "call":
                    fn = inner.child_by_field_name("function")
                    if fn is not None:
                        for u in direct:
                            if fn.start_byte <= u.start_byte < fn.end_byte:
                                found[_squash(_text(pf, alias))] = u.binding
                                break
    return found


def extract_uses(pf: ParsedFile, bindings: list[RawImport]) -> list[UseSite]:
    if pf.language == "python":
        fn_kinds: tuple[str, ...] = _PY_FUNCTIONS
        is_def = _is_definition_py
        locals_of = _py_locals
        ident_types: tuple[str, ...] = ("identifier",)
    elif pf.language in JS_FAMILY:
        fn_kinds = _JS_FUNCTIONS
        is_def = _is_definition_js
        locals_of = _js_locals
        ident_types = ("identifier", "type_identifier", "shorthand_property_identifier")
    else:
        return []
    tracked = _tracked_names(bindings)
    if not tracked:
        return []
    fns = _function_nodes(pf)
    locals_cache: dict[int, set[str]] = {}

    def shadowed(node: Node, name: str, scope: tuple[int, int]) -> bool:
        for parent in ancestors(node):
            if parent.type in fn_kinds:
                if scope != (0, len(pf.source)) and parent.start_byte == scope[0] and parent.end_byte == scope[1]:
                    return False  # the function that owns a lazy import: the import is the binding
                if parent.id not in locals_cache:
                    locals_cache[parent.id] = locals_of(pf, parent)
                if name in locals_cache[parent.id]:
                    return True
        return False

    scopes = {i: _binding_scope(pf, bindings[i], fns) for idxs in tracked.values() for i in idxs}

    def resolve(name: str, node: Node) -> int | None:
        best: tuple[int, int] | None = None
        for index in tracked.get(name, []):
            lo, hi = scopes[index]
            if lo <= node.start_byte and node.end_byte <= hi:
                size = hi - lo
                if best is None or size < best[0]:
                    best = (size, index)
        return None if best is None else best[1]

    uses: list[UseSite] = []
    nodes = list(walk(pf.root))
    idents = [n for n in nodes if n.type in ident_types]
    texts = {n.id: _text(pf, n) for n in idents}
    for node in idents:
        name = texts[node.id]
        if name not in tracked or is_def(node) or _in_import(node):
            continue
        index = resolve(name, node)
        if index is None or shadowed(node, name, scopes[index]):
            continue
        kind, chain, outer = _classify(pf, node)
        uses.append(
            UseSite(
                file=pf.path, binding=index, name=name, kind=kind, via="direct", chain=chain,
                symbol=symbol_of(pf, node),
                start_line=node.start_point[0] + 1, end_line=outer.end_point[0] + 1,
                start_byte=node.start_byte, end_byte=outer.end_byte,
            )
        )  # fmt: skip

    # Second pass: variables that hold an instance of an imported thing.
    instances = _derived_instances(pf, nodes, uses)
    if instances:
        by_head: dict[str, list[tuple[str, int]]] = defaultdict(list)
        for var, index in instances.items():
            by_head[var.split(".")[0]].append((var, index))
        for node in idents:
            for var, index in by_head.get(texts[node.id], []):
                if is_def(node):
                    continue
                if "." in var:  # self.client: match the whole attribute chain
                    cur = node
                    member = "attribute" if pf.language == "python" else "member_expression"
                    while cur.parent is not None and cur.parent.type == member:
                        obj = cur.parent.child_by_field_name("object")
                        if obj is None or obj.id != cur.id:
                            break
                        cur = cur.parent
                        if _squash(_text(pf, cur)) == var:
                            break
                    if _squash(_text(pf, cur)) != var:
                        continue
                    anchor = cur
                else:
                    anchor = node
                    if shadowed(node, var, (0, len(pf.source))) and "." not in var:
                        # a function-local assignment is itself the derivation site
                        pass
                kind, chain, outer = _classify(pf, anchor)
                if kind == "assign" and chain is None and _is_assignment_target(anchor):
                    continue
                uses.append(
                    UseSite(
                        file=pf.path, binding=index, name=var, kind=kind, via="instance", chain=chain,
                        symbol=symbol_of(pf, node),
                        start_line=node.start_point[0] + 1, end_line=outer.end_point[0] + 1,
                        start_byte=node.start_byte, end_byte=outer.end_byte,
                    )
                )  # fmt: skip
    uses.sort(key=lambda u: (u.start_byte, u.via))
    return uses


def _is_assignment_target(node: Node) -> bool:
    parent = node.parent
    if parent is None:
        return False
    if parent.type in ("assignment", "variable_declarator", "assignment_expression"):
        for field in ("left", "name"):
            target = parent.child_by_field_name(field)
            if target is not None and target.id == node.id:
                return True
    return False


class SymbolRange(Frozen):
    symbol: str
    kind: Literal["function", "class"]
    start_line: int
    end_line: int
    start_byte: int
    end_byte: int


def symbol_ranges(pf: ParsedFile) -> list[SymbolRange]:
    """Every named function and class with its qualified symbol and extent."""
    out: list[SymbolRange] = []
    function_like = _PY_FUNCTIONS + _JS_FUNCTIONS
    for node in walk(pf.root):
        kind: Literal["function", "class"] | None = None
        if node.type in ("function_definition", "function_declaration", "method_definition",
                         "generator_function_declaration"):  # fmt: skip
            kind = "function"
        elif node.type in ("class_definition", "class_declaration"):
            kind = "class"
        elif node.type == "variable_declarator":
            value = node.child_by_field_name("value")
            if value is not None and value.type in function_like:
                kind = "function"
        if kind is None:
            continue
        name = node.child_by_field_name("name")
        if name is None or name.type not in ("identifier", "property_identifier", "type_identifier"):
            continue
        out.append(
            SymbolRange(
                symbol=symbol_of(pf, name), kind=kind,
                start_line=node.start_point[0] + 1, end_line=node.end_point[0] + 1,
                start_byte=node.start_byte, end_byte=node.end_byte,
            )
        )  # fmt: skip
    return out
