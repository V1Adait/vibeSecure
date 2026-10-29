"""Tests as evidence of intent (D4): what the repo's own tests say its functions are meant to do.

A test that calls `check_key(key)` inside `pytest.raises(KeyError)` says the author means it to
raise when the key is missing. That is worth knowing next to a check that fails open. It is kept
apart from the attack surface: tests are not nodes and have no edges. Each repo function a test
calls gets a `test_intent` attribute, and nothing else changes.

Per function: how many tests call it and a few examples, each with the test's name as the author
wrote it, a humanised reading of that name, and what the test expects of this call, read from the
syntax around the call:

- `raises`: inside `pytest.raises(E)`, `assertRaises(E, ...)`, `expect(...).toThrow()`,
  `expect(...).rejects.toThrow()`, `assert.throws(...)`; the exception is kept when named;
- `returns`: the call is directly one side of an `assert` comparison (`== x`, `is None`,
  `is True`, `not call`, a bare `assert call`), or the argument of `expect(call).toBe(x)`,
  `.toEqual(x)`, `.toBeNull()`, `.toBeTruthy()` and so on; a literal expected value is kept
  (strings under the same secret rules as call arguments, so a fake key in a test is redacted);
- `calls`: the test only calls it.

A test is a Python function whose name starts with `test`, or a JavaScript/TypeScript `it(...)` or
`test(...)` call. What a test calls is found through its imports (`from pkg.auth import check_key`,
`import pkg.auth as a`, `import { checkKey } from "../lib/auth"`); a call on an object whose type is
not known (`client.get(...)`) is not followed, and a function whose name two repo files share is
not guessed. Test names and docstrings are text the repo wrote and are stored as data, capped; they
are claims, not proof, and nothing here acts on them.
"""

import re
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import Any

from tree_sitter import Node

from vibesecure.l1.callargs import REDACTED, _string_value
from vibesecure.l1.imports import RawImport, extract_imports
from vibesecure.l1.inventory import MAX_FILE_BYTES, is_test_path
from vibesecure.l1.launch import _module_index
from vibesecure.l1.parse import JS_FAMILY, ParsedFile, ancestors, parse_source, walk
from vibesecure.l1.resolve.callgraph import CodeGraph

MAX_TEST_FILES = 400
MAX_EXAMPLES = 5
MAX_NAME = 100
MAX_DOC = 120
MAX_EXPECTED = 40
JS_SUFFIXES = (".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs")
_THROWS = frozenset({"toThrow", "toThrowError", "toThrowErrorMatchingSnapshot", "toThrowErrorMatchingInlineSnapshot"})
_MATCHERS = {
    "toBe": "equal", "toEqual": "equal", "toStrictEqual": "equal", "toBeNull": "None", "toBeUndefined": "None",
    "toBeTruthy": "truthy", "toBeFalsy": "falsy", "toBeDefined": "not None", "toBeGreaterThan": "greater",
}  # fmt: skip
_ASSERT_THROWS = frozenset({"throws", "rejects", "doesNotThrow", "doesNotReject"})
_ASSERT_EQUAL = frozenset({"equal", "strictEqual", "deepEqual", "deepStrictEqual"})
_LITERALS = {"None": "None", "True": "True", "False": "False", "null": "null", "undefined": "undefined", "true": "true", "false": "false"}


@dataclass(frozen=True)
class Expectation:
    kind: str  # raises, returns, calls
    detail: str = ""  # the exception for raises; the expected value or truthiness for returns

    def as_json(self) -> dict[str, Any]:
        out: dict[str, Any] = {"kind": self.kind}
        if self.detail:
            out["detail"] = self.detail
        return out


@dataclass
class FunctionIntent:
    function: str
    tests: set[str] = field(default_factory=set)  # test ids: "file::name"
    examples: list[dict[str, Any]] = field(default_factory=list)
    expects: dict[tuple[str, str], int] = field(default_factory=lambda: defaultdict(int))

    def attrs(self) -> dict[str, Any]:
        return {
            "tests": len(self.tests),
            "expects": [{**Expectation(k, d).as_json(), "tests": n} for (k, d), n in sorted(self.expects.items())][:10],
            "examples": self.examples[:MAX_EXAMPLES],
        }


def _humanise(name: str) -> str:
    return " ".join(name.removeprefix("test").replace("_", " ").split())[:MAX_NAME]


def _strip(node: Node) -> Node:
    while node.type in ("parenthesized_expression", "await", "await_expression") and node.named_children:
        node = node.named_children[0]
    return node


def _literal(pf: ParsedFile, node: Node) -> str | None:
    """A short literal value for an expected result, or None when it is not a literal."""
    node = _strip(node)
    text = pf.text(node).strip()
    if text in _LITERALS:
        return _LITERALS[text]
    if node.type in ("integer", "float", "number"):
        return text[:20]
    if node.type in ("string", "template_string") and "${" not in text and not re.match(r"^[rRbBuU]{0,2}[fF][\"']", text):
        value = _string_value(None, text)
        return value if value == REDACTED else f'"{value[:MAX_EXPECTED]}"'
    return None


# ------------------------------------------------------------------------------------ resolution


@dataclass
class _Bindings:
    defs: dict[str, str] = field(default_factory=dict)  # local name -> repo definition id
    modules: dict[str, str] = field(default_factory=dict)  # local name or dotted prefix -> file


def _python_file_for(modules: dict[str, list[str]], dotted: str) -> str | None:
    files = sorted(modules.get(dotted, ()), key=lambda f: (f.count("/"), f))
    return files[0] if files else None


def _python_bindings(cg: CodeGraph, modules: dict[str, list[str]], test_file: str, imports: list[RawImport]) -> _Bindings:
    b = _Bindings()
    folder = PurePosixPath(test_file).parent
    for imp in imports:
        spec = imp.specifier
        if imp.relative:
            dots = len(spec) - len(spec.lstrip("."))
            base = folder
            for _ in range(dots - 1):
                base = base.parent
            rest = spec.lstrip(".")
            candidate = (base / rest.replace(".", "/")) if rest else base
            files = [f for f in (f"{candidate.as_posix()}.py", f"{candidate.as_posix()}/__init__.py") if f in cg.by_file]
            file = files[0] if files else None
            sub = lambda name: next((f for f in (f"{(candidate / name).as_posix()}.py", f"{(candidate / name).as_posix()}/__init__.py") if f in cg.by_file), None)  # noqa: E731
        else:
            file = _python_file_for(modules, spec)
            sub = lambda name: _python_file_for(modules, f"{spec}.{name}")  # noqa: E731
        if imp.form == "member" and imp.imported_name and imp.local_name:
            d = cg.definitions.get(f"{file}::{imp.imported_name}") if file else None
            if d is not None and d.kind in ("function", "class"):
                b.defs[imp.local_name] = d.id
            elif (sub_file := sub(imp.imported_name)) is not None:
                b.modules[imp.local_name] = sub_file
        elif imp.form == "module" and imp.local_name and file:
            alias_is_module = imp.local_name != spec.split(".")[0] or "." not in spec
            b.modules[imp.local_name if alias_is_module else spec] = file
            if "." in spec and not alias_is_module:
                b.modules[spec] = file
    return b


def _js_resolve(cg: CodeGraph, test_file: str, specifier: str) -> str | None:
    if not specifier.startswith("."):
        return None
    base = (PurePosixPath(test_file).parent / specifier).as_posix()
    parts: list[str] = []
    for p in base.split("/"):
        if p == "..":
            if parts:
                parts.pop()
        elif p not in (".", ""):
            parts.append(p)
    stem = "/".join(parts)
    for suffix in ("", *JS_SUFFIXES):
        if f"{stem}{suffix}" in cg.by_file and (suffix or PurePosixPath(stem).suffix in JS_SUFFIXES):
            return f"{stem}{suffix}"
    for suffix in JS_SUFFIXES:
        if f"{stem}/index{suffix}" in cg.by_file:
            return f"{stem}/index{suffix}"
    return None


def _js_bindings(cg: CodeGraph, test_file: str, imports: list[RawImport]) -> _Bindings:
    b = _Bindings()
    for imp in imports:
        file = _js_resolve(cg, test_file, imp.specifier)
        if file is None or not imp.local_name:
            continue
        if imp.form in ("namespace", "module"):
            b.modules[imp.local_name] = file
        elif imp.form == "member" and imp.imported_name and imp.imported_name != "default":
            d = cg.definitions.get(f"{file}::{imp.imported_name}")
            if d is not None and d.kind in ("function", "class"):
                b.defs[imp.local_name] = d.id
    return b


def _callee_target(pf: ParsedFile, cg: CodeGraph, bindings: _Bindings, call: Node) -> str | None:
    fn = call.child_by_field_name("function")
    if fn is None:
        return None
    text = "".join(pf.text(fn).split())
    if fn.type == "identifier":
        return bindings.defs.get(text)
    if "." in text:
        prefix, _, name = text.rpartition(".")
        file = bindings.modules.get(prefix)
        d = cg.definitions.get(f"{file}::{name}") if file else None
        return d.id if d is not None and d.kind in ("function", "class") else None
    return None


# ----------------------------------------------------------------------------------- expectations


def _python_expectation(pf: ParsedFile, call: Node, test: Node) -> Expectation:
    for a in ancestors(call):
        if a is test:
            break
        if a.type == "with_statement":
            for item in (i for c in a.named_children if c.type == "with_clause" for i in c.named_children if i.type == "with_item"):
                expr = item.child_by_field_name("value")
                if expr is not None and expr.type == "as_pattern" and expr.named_children:
                    expr = expr.named_children[0]
                if expr is not None and expr.type == "call":
                    callee = "".join(pf.text(expr.child_by_field_name("function") or expr).split())
                    if callee.endswith((".raises", "assertRaises", "assertRaisesRegex")) or callee == "raises":
                        args = expr.child_by_field_name("arguments")
                        first = args.named_children[0] if args is not None and args.named_children else None
                        return Expectation("raises", pf.text(first)[:60] if first is not None and first.type != "keyword_argument" else "")
            continue
        if a.type == "call":
            callee = "".join(pf.text(a.child_by_field_name("function") or a).split())
            if callee.endswith(("assertRaises", "assertRaisesRegex")):
                args = a.child_by_field_name("arguments")
                first = args.named_children[0] if args is not None and args.named_children else None
                return Expectation("raises", pf.text(first)[:60] if first is not None else "")
        if a.type == "assert_statement":
            return _python_assert(pf, a, call)
    return Expectation("calls")


def _python_assert(pf: ParsedFile, assertion: Node, call: Node) -> Expectation:
    test_expr = _strip(assertion.named_children[0]) if assertion.named_children else None
    if test_expr is None:
        return Expectation("calls")
    span = (call.start_byte, call.end_byte)
    if (_strip(test_expr).start_byte, _strip(test_expr).end_byte) == span:
        return Expectation("returns", "truthy")
    if test_expr.type == "not_operator":
        arg = test_expr.child_by_field_name("argument")
        if arg is not None and (_strip(arg).start_byte, _strip(arg).end_byte) == span:
            return Expectation("returns", "falsy")
    if test_expr.type == "comparison_operator":
        operands = test_expr.named_children
        ops = " ".join(pf.text(c) for c in test_expr.children if not c.is_named)
        if len(operands) == 2:
            mine = next((o for o in operands if (_strip(o).start_byte, _strip(o).end_byte) == span), None)
            other = next((o for o in operands if o is not mine), None)
            if mine is not None and other is not None:
                value = _literal(pf, other)
                if ops in ("==", "is") and value is not None:
                    return Expectation("returns", value)
                if ops in ("!=", "is not") and value is not None:
                    return Expectation("returns", f"not {value}")
                return Expectation("returns", "(compared)")
    return Expectation("calls")


def _js_chain(pf: ParsedFile, node: Node) -> tuple[list[str], Node | None]:
    """For `expect(x).not.toBe(y)`: (["not", "toBe"], the `expect(...)` call)."""
    names: list[str] = []
    cur: Node | None = node
    while cur is not None and cur.type in ("call_expression", "member_expression"):
        if cur.type == "call_expression":
            fn = cur.child_by_field_name("function")
            if fn is not None and fn.type == "identifier":
                return list(reversed(names)), cur
            cur = fn
        else:
            prop = cur.child_by_field_name("property")
            if prop is not None:
                names.append(pf.text(prop))
            cur = cur.child_by_field_name("object")
    return list(reversed(names)), None


def _js_expectation(pf: ParsedFile, call: Node, test: Node) -> Expectation:
    for a in ancestors(call):
        if a is test:
            break
        if a.type != "call_expression":
            continue
        fn = a.child_by_field_name("function")
        if fn is None:
            continue
        callee = "".join(pf.text(fn).split())
        if callee.startswith("assert.") and callee.split(".", 1)[1] in _ASSERT_THROWS:
            return Expectation("raises")
        if callee.startswith("assert.") and callee.split(".", 1)[1] in _ASSERT_EQUAL:
            args = a.child_by_field_name("arguments")
            named = args.named_children if args is not None else []
            if len(named) >= 2 and (_strip(named[0]).start_byte, _strip(named[0]).end_byte) == (call.start_byte, call.end_byte):
                value = _literal(pf, named[1])
                return Expectation("returns", value if value is not None else "(compared)")
        if fn.type != "member_expression":
            continue
        names, expect_call = _js_chain(pf, a)
        if expect_call is None or "".join(pf.text(expect_call.child_by_field_name("function") or expect_call).split()) != "expect":
            continue
        matcher = names[-1] if names else ""
        eargs = expect_call.child_by_field_name("arguments")
        first = eargs.named_children[0] if eargs is not None and eargs.named_children else None
        inside = first is not None and first.start_byte <= call.start_byte and call.end_byte <= first.end_byte
        if matcher in _THROWS and inside:
            margs = a.child_by_field_name("arguments")
            detail = pf.text(margs.named_children[0])[:60] if margs is not None and margs.named_children and margs.named_children[0].type != "arrow_function" else ""
            return Expectation("raises", detail)
        if matcher in _MATCHERS and first is not None and (_strip(first).start_byte, _strip(first).end_byte) == (call.start_byte, call.end_byte):
            kind = _MATCHERS[matcher]
            negated = "not" in names[:-1]
            if kind == "equal":
                margs = a.child_by_field_name("arguments")
                value = _literal(pf, margs.named_children[0]) if margs is not None and margs.named_children else None
                detail = value if value is not None else "(compared)"
            else:
                detail = kind
            return Expectation("returns", f"not {detail}" if negated else detail)
    return Expectation("calls")


# ----------------------------------------------------------------------------------------- tests


@dataclass(frozen=True)
class _Case:
    name: str
    line: int
    node: Node  # the function (or the callback) whose body is the test
    says: str


def _python_cases(pf: ParsedFile) -> list[_Case]:
    cases: list[_Case] = []
    for node in walk(pf.root):
        if node.type != "function_definition":
            continue
        name_node = node.child_by_field_name("name")
        if name_node is None or not pf.text(name_node).startswith("test"):
            continue
        if any(a.type == "function_definition" for a in ancestors(node)):
            continue  # a helper inside a test
        qual = [pf.text(n) for a in reversed(list(ancestors(node))) if a.type == "class_definition" and (n := a.child_by_field_name("name")) is not None]
        name = ".".join([*qual, pf.text(name_node)])
        body = node.child_by_field_name("body")
        first = body.named_children[0] if body is not None and body.named_children else None
        doc = ""
        if first is not None and first.type == "expression_statement" and first.named_children and first.named_children[0].type == "string":
            doc = " ".join(pf.text(first.named_children[0]).strip("\"' \n").split())[:MAX_DOC]
        cases.append(_Case(name, node.start_point[0] + 1, node, doc or _humanise(pf.text(name_node))))
    return cases


def _js_cases(pf: ParsedFile) -> list[_Case]:
    cases: list[_Case] = []
    for node in walk(pf.root):
        if node.type != "call_expression":
            continue
        fn = node.child_by_field_name("function")
        base = fn.child_by_field_name("object") if fn is not None and fn.type == "member_expression" else fn
        if base is None or base.type != "identifier" or pf.text(base) not in ("it", "test"):
            continue
        args = node.child_by_field_name("arguments")
        named = args.named_children if args is not None else []
        if len(named) < 2 or named[0].type not in ("string", "template_string"):
            continue
        body = next((a for a in named[1:] if a.type in ("arrow_function", "function_expression", "function")), None)
        if body is None:
            continue
        title = " ".join(pf.text(named[0]).strip("\"'` ").split())[:MAX_DOC]
        cases.append(_Case(title[:MAX_NAME], node.start_point[0] + 1, body, title))
    return cases


def find_test_intent(root: Path, files: list[str], cg: CodeGraph) -> dict[str, FunctionIntent]:
    """Per repo function a test calls: how many tests and what they expect of it."""
    modules = _module_index(cg)
    out: dict[str, FunctionIntent] = {}
    tests = [f for f in sorted(files) if is_test_path(f) and f.endswith((".py", *JS_SUFFIXES))][:MAX_TEST_FILES]
    for rel in tests:
        try:
            data = (root / rel).read_bytes()
        except OSError:
            continue
        pf = parse_source(rel, data) if len(data) <= MAX_FILE_BYTES else None
        if pf is None:
            continue
        js = pf.language in JS_FAMILY
        imports = extract_imports(pf)
        bindings = _js_bindings(cg, rel, imports) if js else _python_bindings(cg, modules, rel, imports)
        if not bindings.defs and not bindings.modules:
            continue
        for case in _js_cases(pf) if js else _python_cases(pf):
            found: dict[str, list[Expectation]] = defaultdict(list)  # target -> what this test expects of each call to it
            for node in walk(case.node):
                if node.type not in ("call", "call_expression"):
                    continue
                if not js:  # self.assertRaises(ValueError, func, arg): the function is named, not called
                    callee = "".join(pf.text(node.child_by_field_name("function") or node).split())
                    args = node.child_by_field_name("arguments")
                    named = args.named_children if args is not None else []
                    if callee.endswith(("assertRaises", "assertRaisesRegex")) and len(named) >= 2 and named[1].type == "identifier":
                        named_target = bindings.defs.get(pf.text(named[1]))
                        if named_target is not None:
                            found[named_target].append(Expectation("raises", pf.text(named[0])[:60]))
                target = _callee_target(pf, cg, bindings, node)
                if target is None or is_test_path(cg.definitions[target].file):
                    continue
                found[target].append(_js_expectation(pf, node, case.node) if js else _python_expectation(pf, node, case.node))
            for target, expectations in found.items():
                meaningful = [e for e in dict.fromkeys(expectations) if e.kind != "calls"] or [Expectation("calls")]
                intent = out.setdefault(target, FunctionIntent(target))
                test_id = f"{rel}::{case.name}"
                if test_id in intent.tests:
                    continue  # a test name used twice in one file is counted once
                intent.tests.add(test_id)
                for e in meaningful:
                    intent.expects[(e.kind, e.detail)] += 1
                intent.examples.append({"test": case.name, "file": rel, "line": case.line, "says": case.says, "expects": [e.as_json() for e in meaningful]})
    for intent in out.values():  # examples that say something first
        intent.examples.sort(key=lambda e: (all(x["kind"] == "calls" for x in e["expects"]), e["file"], e["line"]))
    return out
