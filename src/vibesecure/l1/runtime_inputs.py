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
    when_missing: str  # raises, empty, default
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
            out.append(_read(pf, node, name, how, "empty" if default == "none" else "default", default))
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
        out.append(_read(pf, node, name, base, "default" if default != "none" else "empty", default, asserted))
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
