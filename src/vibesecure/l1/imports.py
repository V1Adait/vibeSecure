"""Extract import bindings from a parsed file: what each import brings into scope, and how.

This stage is purely syntactic. It records the specifier as written; mapping a specifier to a
package (or to repo code, the standard library, a Node built-in) happens in inventory.py, where
repo-wide facts are known.
"""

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
            dynamic = _py_dynamic(pf, node)
            if dynamic is not None:
                found.append(dynamic)
    return found


def _py_dynamic(pf: ParsedFile, call: Node) -> RawImport | None:
    """`importlib.import_module("x")`, `import_module("x")` and `__import__("x")`."""
    function = call.child_by_field_name("function")
    if function is None:
        return None
    callee = pf.text(function).strip()
    if callee not in ("importlib.import_module", "import_module", "__import__"):
        return None
    arguments = call.child_by_field_name("arguments")
    literal = ""
    if arguments is not None:
        for arg in arguments.named_children:
            if arg.type == "string":
                literal = pf.text(arg).strip("'\"")
            break
    _, lazy, optional = _py_context(pf, call)
    return RawImport(
        file=pf.path, language="python", specifier=literal, local_name=None, imported_name=None,
        form="dynamic", lazy=lazy, optional=optional, **_loc(call),
    )  # fmt: skip


# ------------------------------------------------------------------------------- JavaScript family


def _js_string(pf: ParsedFile, node: Node | None) -> str | None:
    if node is None or node.type != "string":
        return None
    return pf.text(node)[1:-1]


def _js_lazy(node: Node) -> bool:
    return any(
        p.type in ("function_declaration", "function_expression", "arrow_function", "method_definition",
                   "function", "generator_function_declaration")
        for p in ancestors(node)
    )  # fmt: skip


def _js_imports(pf: ParsedFile) -> list[RawImport]:
    found: list[RawImport] = []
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
            literal = _js_string(pf, first)
            if function.type == "identifier" and pf.text(function) == "require":
                found.extend(_js_require(pf, node, literal))
            elif function.type == "import":
                found.append(
                    RawImport(
                        file=pf.path, language=pf.language, specifier=literal or "", local_name=None,
                        imported_name=None, form="dynamic", lazy=_js_lazy(node), **_loc(node),
                    )
                )  # fmt: skip
    return found


def _js_require(pf: ParsedFile, call: Node, literal: str | None) -> list[RawImport]:
    parent = call.parent
    # `await require(...)` and parenthesised forms are rare; the declarator form is the norm.
    if literal is None:
        return [
            RawImport(
                file=pf.path, language=pf.language, specifier="", local_name=None,
                imported_name=None, form="dynamic", lazy=_js_lazy(call), **_loc(call),
            )  # fmt: skip
        ]
    lazy = _js_lazy(call)
    if parent is not None and parent.type == "variable_declarator":
        name = parent.child_by_field_name("name")
        if name is not None and name.type == "identifier":
            return [
                RawImport(
                    file=pf.path, language=pf.language, specifier=literal, local_name=pf.text(name),
                    imported_name=None, form="module", lazy=lazy, **_loc(call),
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
                            imported_name=ident, form="member", lazy=lazy, **_loc(call),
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
                                form="member", lazy=lazy, **_loc(call),
                            )  # fmt: skip
                        )
            if out:
                return out
    return [
        RawImport(
            file=pf.path, language=pf.language, specifier=literal, local_name=None,
            imported_name=None, form="side_effect", lazy=lazy, **_loc(call),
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
