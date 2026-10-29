"""Runtime inputs, part 1: environment variables, and what the code does when one is missing.

The failure question "what happens when the model key is not set?" is answered from the syntax of
each read, never from comments (the parser does not see them):

- `os.environ["X"]`: a missing value raises (KeyError): the app fails loudly
- `os.getenv("X")`, `os.environ.get("X")`, `process.env.X`, `import.meta.env.X`: a missing value
  is silently None or undefined, and the code carries on unless it checks
- a second argument, or `?? x` / `|| x` after the read: it falls back to a default. Only the kind
  of default is kept (empty, literal, expression), never the value: values are not stored
- `process.env.X!` (TypeScript): asserted present, but nothing checks at run time
- read at module level: at startup; inside a function: late, when that code runs, often mid-request

Test files, vendored and generated code are left out. Each variable becomes one RuntimeInput node,
with a `reads_input` edge from the function (or file) that reads it.
"""

import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from tree_sitter import Node

from vibesecure.l0.coverage import classify, package_bin_files
from vibesecure.l1.inventory import MAX_FILE_BYTES, is_test_path, looks_generated
from vibesecure.l1.parse import ParsedFile, ancestors, parse_source, walk
from vibesecure.schema.evidence import Frozen

_NAME = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_FUNCTIONS = frozenset({
    "function_definition", "lambda", "function_declaration", "function_expression", "arrow_function",
    "method_definition", "generator_function_declaration", "generator_function",
})  # fmt: skip
_JS_ENV = ("process.env", "import.meta.env")
_SECRET_LIKE = re.compile(r"(KEY|TOKEN|SECRET|PASSWORD|PASSWD|CREDENTIAL|PRIVATE|AUTH|DSN|SERVICE_ROLE|BEARER)", re.IGNORECASE)


class EnvRead(Frozen):
    name: str
    file: str
    start_line: int
    end_line: int
    start_byte: int
    end_byte: int
    how: str  # index, get, getenv, process.env, import.meta.env
    when_missing: str  # raises, empty, default, or checked (empty, but the code tests for that and stops before using it)
    default: str = "none"  # none, empty, literal, expression (the value itself is never kept)
    asserted: bool = False  # TypeScript `!`: claimed present, not checked
    at_startup: bool = False  # read at module level


@dataclass
class EnvInput:
    """One environment variable, over all its reads."""

    name: str
    reads: list[EnvRead]
    defined_in: list[str]

    @property
    def secret_like(self) -> bool:
        return bool(_SECRET_LIKE.search(self.name))

    @property
    def required(self) -> bool:  # some read fails loudly when it is missing
        return any(r.when_missing == "raises" for r in self.reads)

    @property
    def has_default(self) -> bool:
        return any(r.when_missing == "default" for r in self.reads)

    @property
    def validated_at_startup(self) -> bool:  # a missing value stops the app as it starts, not mid-request
        return any(r.when_missing == "raises" and r.at_startup for r in self.reads)

    @property
    def empty_when_missing(self) -> bool:  # some read carries on with None or undefined: the case to check for failing open
        return any(r.when_missing == "empty" for r in self.reads)

    def attrs(self) -> dict[str, Any]:
        return {
            "kind": "env_var", "secret_like": self.secret_like, "required": self.required, "has_default": self.has_default,
            "validated_at_startup": self.validated_at_startup, "empty_when_missing": self.empty_when_missing,
            "read_late": any(not r.at_startup for r in self.reads), "asserted_unchecked": any(r.asserted for r in self.reads),
            "defaults": sorted({r.default for r in self.reads if r.default != "none"}), "reads": len(self.reads),
            "files": sorted({r.file for r in self.reads})[:10], "defined_in": self.defined_in[:10],
        }  # fmt: skip


def _string_value(pf: ParsedFile, node: Node | None) -> str | None:
    if node is None or node.type not in ("string", "template_string"):
        return None
    text = pf.text(node).strip()
    text = re.sub(r"^[rRbBuUfF]*", "", text)
    if len(text) >= 2 and text[0] in "'\"`" and text[-1] == text[0]:
        return text[1:-1]
    return None


def _default_kind(pf: ParsedFile, node: Node | None) -> str:
    if node is None:
        return "none"
    if node.type == "none" or pf.text(node) in ("None", "undefined", "null"):
        return "none"
    value = _string_value(pf, node)
    if value is not None:
        return "empty" if value == "" else "literal"
    if node.type in ("integer", "float", "number", "true", "false"):
        return "literal"
    return "expression"


def _at_startup(node: Node) -> bool:
    return not any(a.type in _FUNCTIONS for a in ancestors(node))


def _read(pf: ParsedFile, node: Node, name: str, how: str, when_missing: str, default: str = "none", asserted: bool = False) -> EnvRead:
    return EnvRead(name=name, file=pf.path, start_line=node.start_point[0] + 1, end_line=node.end_point[0] + 1, start_byte=node.start_byte,
                   end_byte=node.end_byte, how=how, when_missing=when_missing, default=default, asserted=asserted, at_startup=_at_startup(node))  # fmt: skip


_EXITS = ("raise_statement", "return_statement", "throw_statement")
_EXIT_CALLS = re.compile(r"\b(sys\.exit|exit|quit|abort|process\.exit|os\._exit)\s*\(")


def _value_target(pf: ParsedFile, node: Node) -> str:
    """The variable a read is assigned to (`token = os.environ.get("T")`), or empty."""
    outer = node
    while outer.parent is not None and outer.parent.type in ("parenthesized_expression", "non_null_expression", "await_expression"):
        outer = outer.parent
    parent = outer.parent
    if parent is None or parent.type not in ("assignment", "variable_declarator", "assignment_expression"):
        return ""
    value = parent.child_by_field_name("right") or parent.child_by_field_name("value")
    target = parent.child_by_field_name("left") or parent.child_by_field_name("name")
    if value is None or target is None or value.start_byte != outer.start_byte or target.type != "identifier":
        return ""
    return pf.text(target)


def _checked_after_read(pf: ParsedFile, node: Node) -> bool:
    """The code tests the value for being empty and stops (returns, raises, exits) before using it:
    `if not token: raise ...`, `if (!token) return`. Then a missing value is handled, not silently empty."""
    name = _value_target(pf, node)
    if not name:
        return False
    scope = next((a for a in ancestors(node) if a.type in _FUNCTIONS), pf.root)
    negative = re.compile(
        rf"(^|[\s(!])(not\s+{re.escape(name)}\b|{re.escape(name)}\s+is\s+None\b|{re.escape(name)}\s*(==|===)\s*(None|null|undefined)\b|!\s*{re.escape(name)}\b|"
        rf"len\(\s*{re.escape(name)}\s*\)\s*==\s*0)"
    )
    for stmt in walk(scope):
        if stmt.type != "if_statement" or stmt.start_byte < node.start_byte:
            continue
        cond = stmt.child_by_field_name("condition")
        body = stmt.child_by_field_name("consequence")
        if cond is None or body is None or not negative.search(pf.text(cond)):
            continue
        if any(n.type in _EXITS for n in walk(body)) or _EXIT_CALLS.search(pf.text(body)):
            return True
    return False


def _python_reads(pf: ParsedFile) -> list[EnvRead]:
    out: list[EnvRead] = []
    for node in walk(pf.root):
        if node.type == "subscript":
            value = node.child_by_field_name("value")
            index = node.child_by_field_name("subscript")
            name = _string_value(pf, index)
            if value is not None and pf.text(value) in ("os.environ", "environ") and name and _NAME.match(name):
                out.append(_read(pf, node, name, "index", "raises"))
        elif node.type == "call":
            func = node.child_by_field_name("function")
            fn = pf.text(func) if func is not None else ""
            how = "get" if fn in ("os.environ.get", "environ.get") else "getenv" if fn in ("os.getenv", "getenv") else ""
            args = node.child_by_field_name("arguments")
            if not how or args is None:
                continue
            positional = [a for a in args.named_children if a.type not in ("keyword_argument", "comment")]
            keyword: dict[str, Node | None] = {}
            for k in args.named_children:
                key = k.child_by_field_name("name") if k.type == "keyword_argument" else None
                if key is not None:
                    keyword[pf.text(key)] = k.child_by_field_name("value")
            name = _string_value(pf, positional[0]) if positional else None
            if not name or not _NAME.match(name):
                continue
            default = _default_kind(pf, positional[1] if len(positional) > 1 else keyword.get("default"))
            when_missing = "empty" if default == "none" else "default"
            if when_missing == "empty" and _checked_after_read(pf, node):
                when_missing = "checked"  # the code stops or returns when the value is missing: handled, not silently empty
            out.append(_read(pf, node, name, how, when_missing, default))
    return out


def _js_reads(pf: ParsedFile) -> list[EnvRead]:
    out: list[EnvRead] = []
    for node in walk(pf.root):
        if node.type not in ("member_expression", "subscript_expression"):
            continue
        obj = node.child_by_field_name("object")
        base = pf.text(obj) if obj is not None else ""
        if base not in _JS_ENV:
            continue
        if node.type == "member_expression":
            prop = node.child_by_field_name("property")
            name = pf.text(prop) if prop is not None else ""
        else:
            name = _string_value(pf, node.child_by_field_name("index")) or ""
        if not _NAME.match(name):
            continue
        outer = node
        while outer.parent is not None and outer.parent.type == "parenthesized_expression":
            outer = outer.parent
        parent = outer.parent
        asserted = parent is not None and parent.type == "non_null_expression"
        default = "none"
        if parent is not None and parent.type == "binary_expression":
            op = parent.child_by_field_name("operator")
            if op is not None and pf.text(op) in ("??", "||") and parent.child_by_field_name("left") == outer:
                default = _default_kind(pf, parent.child_by_field_name("right"))
                default = "expression" if default == "none" else default
        when_missing = "default" if default != "none" else "empty"
        if when_missing == "empty" and not asserted and _checked_after_read(pf, outer):
            when_missing = "checked"
        out.append(_read(pf, node, name, base, when_missing, default, asserted))
    return out


def find_env_reads(root: Path, files: list[str]) -> list[EnvRead]:
    reads: list[EnvRead] = []
    kept = package_bin_files(root, files)
    for f in files:
        kind, language = classify(f, kept)
        if kind != "code" or language not in ("python", "typescript", "javascript") or is_test_path(f):
            continue
        try:
            data = (root / f).read_bytes()
        except OSError:
            continue
        if len(data) > MAX_FILE_BYTES or looks_generated(data) or (b"environ" not in data and b".env" not in data and b"getenv" not in data):
            continue
        pf = parse_source(f, data)
        if pf is not None:
            reads += _python_reads(pf) if pf.language == "python" else _js_reads(pf)
    return sorted(reads, key=lambda r: (r.name, r.file, r.start_byte))


def group_env_inputs(reads: list[EnvRead], defined: dict[str, list[str]] | None = None) -> list[EnvInput]:
    by: dict[str, list[EnvRead]] = {}
    for r in reads:
        by.setdefault(r.name, []).append(r)
    defined = defined or {}
    return [EnvInput(name=n, reads=by[n], defined_in=sorted(defined.get(n, []))) for n in sorted(by)]


__all__ = ["EnvInput", "EnvRead", "find_env_reads", "group_env_inputs"]
