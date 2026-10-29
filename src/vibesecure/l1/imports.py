"""Extract import bindings from a parsed file: what each import brings into scope, and how.

This stage is purely syntactic. It records the specifier as written; mapping a specifier to a
package (or to repo code, the standard library, a Node built-in) happens in inventory.py, where
repo-wide facts are known.
"""

from collections.abc import Callable
from functools import cache
from typing import Literal, TypedDict

from tree_sitter import Node

from vibesecure.l1.parse import JS_FAMILY, ParsedFile, ancestors, walk
from vibesecure.schema.evidence import Frozen

Form = Literal["module", "member", "namespace", "star", "side_effect", "dynamic", "reexport"]


class RawImport(Frozen):
    file: str
    language: str
    specifier: str  # "langchain_core.messages", ".models", "@scope/pkg/sub", "" when dynamic and unknown
    local_name: str | None  # the name bound in this file; None for side-effect and star forms
    imported_name: str | None  # the member pulled in ("OpenAI" in `from openai import OpenAI`)
    form: Form
    type_only: bool = False  # imported only for type checking
    lazy: bool = False  # inside a function body
    optional: bool = False  # inside try/except ImportError
    relative: bool = False  # Python `from . import x`
    # Dynamic loads only (`importlib.import_module(x)`, `require(x)`, `import(x)`): the argument as
    # written, its literal start when it is built from a string plus something unknown
    # (`f"langchain_{name}"` gives "langchain_"), and whether `specifier` came from a constant
    # assigned once in the same file instead of a literal at the call.
    argument: str | None = None
    prefix: str | None = None
    constant: bool = False
    start_line: int
    end_line: int
    start_byte: int
    end_byte: int


class _Loc(TypedDict):
    start_line: int
    end_line: int
    start_byte: int
    end_byte: int


def _loc(node: Node) -> _Loc:
    return {
        "start_line": node.start_point[0] + 1,
        "end_line": node.end_point[0] + 1,
        "start_byte": node.start_byte,
        "end_byte": node.end_byte,
    }


# ---------------------------------------------------------------------------------------- Python


def _py_context(pf: ParsedFile, node: Node) -> tuple[bool, bool, bool]:
    """(type_only, lazy, optional) from the statements around an import."""
    type_only = lazy = optional = False
    child = node
    for parent in ancestors(node):
        if parent.type in ("function_definition", "lambda"):
            lazy = True
        elif parent.type == "if_statement":
            condition = parent.child_by_field_name("condition")
            body = parent.child_by_field_name("consequence")
            if (
                condition is not None
                and body is not None
                and pf.text(condition).strip() in ("TYPE_CHECKING", "typing.TYPE_CHECKING")
                and body.start_byte <= child.start_byte < body.end_byte
            ):
                type_only = True
        elif parent.type == "try_statement":
            for clause in parent.children:
                if clause.type == "except_clause" and any(
                    name in pf.text(clause) for name in ("ImportError", "ModuleNotFoundError")
                ):
                    optional = True
        child = parent
    return type_only, lazy, optional


def _py_dotted(pf: ParsedFile, node: Node) -> str:
    return "".join(pf.text(node).split())


def _py_imports(pf: ParsedFile) -> list[RawImport]:
    found: list[RawImport] = []
    constants = cache(lambda: _py_constants(pf))  # built only if a dynamic import shows up
    for node in walk(pf.root):
        if node.type == "import_statement":
            type_only, lazy, optional = _py_context(pf, node)
            for name in node.children_by_field_name("name"):
                if name.type == "aliased_import":
                    module = name.child_by_field_name("name")
                    alias = name.child_by_field_name("alias")
                    if module is None:
                        continue
                    spec = _py_dotted(pf, module)
                    local = pf.text(alias) if alias is not None else spec.split(".")[0]
                    form: Form = "module"
                    found.append(
                        RawImport(
                            file=pf.path, language="python", specifier=spec, local_name=local,
                            imported_name=None, form=form, type_only=type_only, lazy=lazy,
                            optional=optional, **_loc(node),
                        )
                    )  # fmt: skip
                elif name.type == "dotted_name":
                    spec = _py_dotted(pf, name)
                    found.append(
                        RawImport(
                            file=pf.path, language="python", specifier=spec,
                            local_name=spec.split(".")[0], imported_name=None, form="module",
                            type_only=type_only, lazy=lazy, optional=optional, **_loc(node),
                        )
                    )  # fmt: skip
        elif node.type == "import_from_statement":
            type_only, lazy, optional = _py_context(pf, node)
            module = node.child_by_field_name("module_name")
            if module is None:
                continue
            relative = module.type == "relative_import"
            spec = _py_dotted(pf, module)
            names = node.children_by_field_name("name")
            if any(c.type == "wildcard_import" for c in node.children):
                found.append(
                    RawImport(
                        file=pf.path, language="python", specifier=spec, local_name=None,
                        imported_name="*", form="star", type_only=type_only, lazy=lazy,
                        optional=optional, relative=relative, **_loc(node),
                    )
                )  # fmt: skip
                continue
            for name in names:
                if name.type == "aliased_import":
                    inner = name.child_by_field_name("name")
                    alias = name.child_by_field_name("alias")
                    if inner is None:
                        continue
                    imported = _py_dotted(pf, inner)
                    local = pf.text(alias) if alias is not None else imported
                else:
                    imported = _py_dotted(pf, name)
                    local = imported
                found.append(
                    RawImport(
                        file=pf.path, language="python", specifier=spec, local_name=local,
                        imported_name=imported, form="member", type_only=type_only, lazy=lazy,
                        optional=optional, relative=relative, **_loc(node),
                    )
                )  # fmt: skip
        elif node.type == "call":
            dynamic = _py_dynamic(pf, node, constants)
            if dynamic is not None:
                found.append(dynamic)
    return found


def _py_literal(pf: ParsedFile, node: Node) -> str | None:
    """The value of a plain string literal (no f-string holes), else None."""
    if node.type != "string" or any(c.type == "interpolation" for c in node.children):
        return None
    return "".join(pf.text(c) for c in node.children if c.type == "string_content")


def _py_constants(pf: ParsedFile) -> dict[str, str]:
    """Names assigned a plain string exactly once in this file (`PLUGIN = "some_plugin"`)."""
    seen: dict[str, list[str | None]] = {}
    for node in walk(pf.root):
        if node.type != "assignment":
            continue
        left, right = node.child_by_field_name("left"), node.child_by_field_name("right")
        if left is not None and left.type == "identifier":
            seen.setdefault(pf.text(left), []).append(_py_literal(pf, right) if right is not None else None)
    return {name: v[0] for name, v in seen.items() if len(v) == 1 and v[0]}


def _py_argument(pf: ParsedFile, arg: Node, constants: Callable[[], dict[str, str]]) -> tuple[str, str | None, bool]:
    """(specifier, prefix, from_constant) for the first argument of a dynamic import."""
    literal = _py_literal(pf, arg)
    if literal is not None:
        return literal, None, False
    if arg.type == "string":  # f"langchain_{name}": the text before the first hole
        hole = next(c for c in arg.children if c.type == "interpolation")
        start = next((c for c in arg.children if c.type == "string_content"), None)
        text = pf.source[start.start_byte : hole.start_byte].decode("utf-8", errors="replace") if start is not None and start.start_byte < hole.start_byte else ""
        return "", text or None, False
    if arg.type == "binary_operator" and pf.text(arg.children[1]) == "+":  # "plugin_" + name
        left = arg.child_by_field_name("left")
        lit = _py_literal(pf, left) if left is not None else None
        return "", lit or None, False
    if arg.type == "identifier":
        value = constants().get(pf.text(arg))
        if value:
            return value, None, True
    return "", None, False


def _py_dynamic(pf: ParsedFile, call: Node, constants: Callable[[], dict[str, str]]) -> RawImport | None:
    """`importlib.import_module("x")`, `import_module("x")` and `__import__("x")`."""
    function = call.child_by_field_name("function")
    if function is None:
        return None
    callee = pf.text(function).strip()
    if callee not in ("importlib.import_module", "import_module", "__import__"):
        return None
    arguments = call.child_by_field_name("arguments")
    first = arguments.named_children[0] if arguments is not None and arguments.named_children else None
    literal, prefix, constant = _py_argument(pf, first, constants) if first is not None else ("", None, False)
    _, lazy, optional = _py_context(pf, call)
    return RawImport(
        file=pf.path, language="python", specifier=literal, local_name=None, imported_name=None,
        form="dynamic", lazy=lazy, optional=optional,
        argument=pf.text(first)[:80] if first is not None else None, prefix=prefix, constant=constant,
        **_loc(call),
    )  # fmt: skip


# ------------------------------------------------------------------------------- JavaScript family


def _js_string(pf: ParsedFile, node: Node | None) -> str | None:
    if node is None or node.type != "string":
        return None
    return pf.text(node)[1:-1]


def _js_constants(pf: ParsedFile) -> dict[str, str]:
    """Names declared with a plain string exactly once in this file (`const PLUGIN = "some-plugin"`)."""
    seen: dict[str, list[str | None]] = {}
    for node in walk(pf.root):
        if node.type != "variable_declarator":
            continue
        name, value = node.child_by_field_name("name"), node.child_by_field_name("value")
        if name is not None and name.type == "identifier":
            seen.setdefault(pf.text(name), []).append(_js_string(pf, value))
    return {n: v[0] for n, v in seen.items() if len(v) == 1 and v[0]}


def _js_argument(pf: ParsedFile, arg: Node | None, constants: Callable[[], dict[str, str]]) -> tuple[str, str | None, bool]:
    """(specifier, prefix, from_constant) for the argument of `require(...)` or `import(...)`."""
    if arg is None:
        return "", None, False
    literal = _js_string(pf, arg)
    if literal is not None:
        return literal, None, False
    if arg.type == "template_string":  # `@ai-sdk/${name}`: the text before the first hole
        hole = next((c for c in arg.children if c.type == "template_substitution"), None)
        if hole is None:
            return pf.text(arg)[1:-1], None, False
        return "", pf.source[arg.start_byte + 1 : hole.start_byte].decode("utf-8", errors="replace") or None, False
    if arg.type == "binary_expression":  # "plugin-" + name
        left, op = arg.child_by_field_name("left"), arg.child_by_field_name("operator")
        lit = _js_string(pf, left)
        if op is not None and pf.text(op) == "+" and lit:
            return "", lit, False
        return "", None, False
    if arg.type == "identifier":
        value = constants().get(pf.text(arg))
        if value:
            return value, None, True
    return "", None, False


def _js_lazy(node: Node) -> bool:
    return any(
        p.type in ("function_declaration", "function_expression", "arrow_function", "method_definition",
                   "function", "generator_function_declaration")
        for p in ancestors(node)
    )  # fmt: skip


def _js_imports(pf: ParsedFile) -> list[RawImport]:
    found: list[RawImport] = []
    constants = cache(lambda: _js_constants(pf))  # built only if a dynamic load shows up
    for node in walk(pf.root):
        if node.type == "import_statement":
            spec = _js_string(pf, node.child_by_field_name("source"))
            if spec is None:
                continue
            whole_type_only = any(c.text == b"type" and not c.is_named for c in node.children)
            clause = next((c for c in node.children if c.type == "import_clause"), None)
            require_clause = next((c for c in node.children if c.type == "import_require_clause"), None)
            if require_clause is not None:
                ident = next((c for c in require_clause.children if c.type == "identifier"), None)
                if ident is not None:
                    found.append(
                        RawImport(
                            file=pf.path, language=pf.language, specifier=spec,
                            local_name=pf.text(ident), imported_name=None, form="module",
                            lazy=False, **_loc(node),
                        )
                    )  # fmt: skip
                continue
            if clause is None:
                found.append(
                    RawImport(
                        file=pf.path, language=pf.language, specifier=spec, local_name=None,
                        imported_name=None, form="side_effect", **_loc(node),
                    )
                )  # fmt: skip
                continue
            for child in clause.children:
                if child.type == "identifier":  # default import
                    found.append(
                        RawImport(
                            file=pf.path, language=pf.language, specifier=spec,
                            local_name=pf.text(child), imported_name="default", form="member",
                            type_only=whole_type_only, **_loc(node),
                        )
                    )  # fmt: skip
                elif child.type == "namespace_import":
                    ident = next((c for c in child.children if c.type == "identifier"), None)
                    if ident is not None:
                        found.append(
                            RawImport(
                                file=pf.path, language=pf.language, specifier=spec,
                                local_name=pf.text(ident), imported_name="*", form="namespace",
                                type_only=whole_type_only, **_loc(node),
                            )
                        )  # fmt: skip
                elif child.type == "named_imports":
                    for spec_node in child.children:
                        if spec_node.type != "import_specifier":
                            continue
                        name = spec_node.child_by_field_name("name")
                        alias = spec_node.child_by_field_name("alias")
                        if name is None:
                            continue
                        item_type_only = whole_type_only or any(
                            c.text == b"type" and not c.is_named for c in spec_node.children
                        )
                        found.append(
                            RawImport(
                                file=pf.path, language=pf.language, specifier=spec,
                                local_name=pf.text(alias) if alias is not None else pf.text(name),
                                imported_name=pf.text(name), form="member",
                                type_only=item_type_only, **_loc(node),
                            )
                        )  # fmt: skip
        elif node.type == "export_statement":
            spec = _js_string(pf, node.child_by_field_name("source"))
            if spec is not None:  # export { x } from "p" / export * from "p"
                found.append(
                    RawImport(
                        file=pf.path, language=pf.language, specifier=spec, local_name=None,
                        imported_name="*", form="reexport", **_loc(node),
                    )
                )  # fmt: skip
        elif node.type == "call_expression":
            function = node.child_by_field_name("function")
            if function is None:
                continue
            arguments = node.child_by_field_name("arguments")
            first = arguments.named_children[0] if arguments is not None and arguments.named_children else None
            if function.type == "identifier" and pf.text(function) == "require":
                found.extend(_js_require(pf, node, first, constants))
            elif function.type == "import":
                literal, prefix, constant = _js_argument(pf, first, constants)
                found.append(
                    RawImport(
                        file=pf.path, language=pf.language, specifier=literal, local_name=None,
                        imported_name=None, form="dynamic", lazy=_js_lazy(node),
                        argument=pf.text(first)[:80] if first is not None else None,
                        prefix=prefix, constant=constant, **_loc(node),
                    )
                )  # fmt: skip
    return found


def _js_require(pf: ParsedFile, call: Node, first: Node | None, constants: Callable[[], dict[str, str]]) -> list[RawImport]:
    parent = call.parent
    literal, prefix, constant = _js_argument(pf, first, constants)
    argument = pf.text(first)[:80] if first is not None else None
    # `await require(...)` and parenthesised forms are rare; the declarator form is the norm.
    if not literal:
        return [
            RawImport(
                file=pf.path, language=pf.language, specifier="", local_name=None,
                imported_name=None, form="dynamic", lazy=_js_lazy(call), argument=argument,
                prefix=prefix, **_loc(call),
            )  # fmt: skip
        ]
    lazy = _js_lazy(call)
    if parent is not None and parent.type == "variable_declarator":
        name = parent.child_by_field_name("name")
        if name is not None and name.type == "identifier":
            return [
                RawImport(
                    file=pf.path, language=pf.language, specifier=literal, local_name=pf.text(name),
                    imported_name=None, form="module", lazy=lazy, argument=argument, constant=constant, **_loc(call),
                )  # fmt: skip
            ]
        if name is not None and name.type == "object_pattern":
            out: list[RawImport] = []
            for item in name.children:
                if item.type == "shorthand_property_identifier_pattern":
                    ident = pf.text(item)
                    out.append(
                        RawImport(
                            file=pf.path, language=pf.language, specifier=literal, local_name=ident,
                            imported_name=ident, form="member", lazy=lazy, argument=argument, constant=constant, **_loc(call),
                        )  # fmt: skip
                    )
                elif item.type == "pair_pattern":
                    key = item.child_by_field_name("key")
                    value = item.child_by_field_name("value")
                    if key is not None and value is not None and value.type == "identifier":
                        out.append(
                            RawImport(
                                file=pf.path, language=pf.language, specifier=literal,
                                local_name=pf.text(value), imported_name=pf.text(key),
                                form="member", lazy=lazy, argument=argument, constant=constant, **_loc(call),
                            )  # fmt: skip
                        )
            if out:
                return out
    return [
        RawImport(
            file=pf.path, language=pf.language, specifier=literal, local_name=None,
            imported_name=None, form="side_effect", lazy=lazy, argument=argument, constant=constant, **_loc(call),
        )  # fmt: skip
    ]


def extract_imports(pf: ParsedFile) -> list[RawImport]:
    if pf.language == "python":
        found = _py_imports(pf)
    elif pf.language in JS_FAMILY:
        found = _js_imports(pf)
    else:
        found = []
    found.sort(key=lambda i: (i.start_byte, i.local_name or ""))
    return found
