"""Control flow inside one function: the order things run in, and whether a check really stops them.

Built in-house on tree-sitter (decision D1: no Joern), for Python and JavaScript/TypeScript. The
graph has one node per simple statement and one per piece of a condition, so `a or check(x)` is
two nodes with the short-circuit edge between them. Edges are `next`, `true`/`false` (a branch),
`jump` (return, break, continue), `exc` (an exception, only where a `try` or `finally` could see
it), `case` and `nomatch`. `finally` blocks are copied per exit so a `return` inside `try` does
not appear to fall through to the code after it.

The question the graph answers is `enforcement`: does a check keep a protected call from running
when the check fails? Take away the edges where the check lets execution continue; if the
protected call can still be reached, the check does not enforce, and the path that gets there is
returned as the witness. That covers a check that is skipped on some path, one whose failure
falls through (`if not ok: log(...)` with no return), one whose exception a handler swallows, and
one whose result is never looked at.

Things this does not know, and says so instead of guessing: what a call does when it fails (the
caller passes `raises`), which exception type a handler catches (a typed handler is treated as
possibly missing it), and a result tested in an expression whose meaning it cannot read.
"""

import re
from collections import Counter
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field

import networkx as nx
from tree_sitter import Node

from vibesecure.l1.parse import JS_FAMILY, ParsedFile

ENTRY, EXIT_RETURN, EXIT_RAISE = 0, 1, 2
MAX_NODES = 5000

PY_FUNCTIONS = ("function_definition", "lambda")
JS_FUNCTIONS = (
    "function_declaration", "function_expression", "arrow_function", "method_definition",
    "generator_function_declaration", "generator_function",
)  # fmt: skip
_PY_CALLS = ("call", "await")
_JS_CALLS = ("call_expression", "await_expression", "new_expression")
_PY_CATCH_ALL = ("Exception", "BaseException")
_NONE_WORDS = frozenset({"None", "null", "undefined"})
_FALSE_WORDS = frozenset({"False", "false"})
_TRUE_WORDS = frozenset({"True", "true"})

Span = tuple[int, int]


@dataclass(slots=True)
class CNode:
    id: int
    kind: str  # entry, exit, stmt, cond, loop, assert, return, raise, jump, join
    start_byte: int = -1  # joins and exits have no span, so they never match a call
    end_byte: int = -1
    start_line: int = 0
    skipped: tuple[Span, ...] = ()  # parts evaluated only sometimes (right of `and`, a ternary arm)
    test_call: Span | None = None  # a condition: the call whose result it tests
    test_name: str | None = None  # a condition: the bare name it tests
    test_kind: str = "value"  # what the condition being true means: value, is_none, not_none, unknown
    assigns: str | None = None  # `name = call(...)`: the name and the call
    assign_call: Span | None = None
    typed_handlers: bool = False  # an exception dispatch whose handlers all name exception types
    handler_entries: tuple[int, ...] = ()  # an exception dispatch: where each handler starts
    returns: str = ""  # a return: nothing, false, true, predicate (a comparison or boolean), value
    raise_text: str = ""  # a raise or throw: the exception as written, without arguments; "" for a bare re-raise


@dataclass(frozen=True, slots=True)
class Step:
    start_byte: int
    end_byte: int
    line: int
    kind: str
    edge: str  # the edge taken to leave this step


@dataclass(frozen=True, slots=True)
class Enforcement:
    status: str
    enforced: bool
    reason: str
    witness: tuple[Step, ...] = ()
    via_assert: bool = False  # enforced only by an `assert`, which Python drops under -O
    maybe: bool = False  # the bypass goes through a typed handler that may not catch this exception


@dataclass
class CFG:
    nodes: list[CNode] = field(default_factory=list)
    edges: list[tuple[int, int, str]] = field(default_factory=list)
    language: str = "python"
    expression_body: bool = False  # a lambda or concise arrow function: its one expression is returned
    expression_returns: str = "value"  # what that expression is, as for a return statement

    def node_at(self, span: Span) -> CNode | None:
        """The innermost node whose text contains the span."""
        best: CNode | None = None
        for n in self.nodes:
            if n.start_byte <= span[0] and span[1] <= n.end_byte and n.start_byte >= 0:
                if best is None or n.end_byte - n.start_byte < best.end_byte - best.start_byte:
                    best = n
        return best

    def graph(self, without: frozenset[tuple[int, int, str]] = frozenset()) -> "nx.DiGraph[int]":
        g: nx.DiGraph[int] = nx.DiGraph()
        g.add_nodes_from(n.id for n in self.nodes)
        for a, b, label in self.edges:
            if (a, b, label) not in without:
                # Several edges can join the same pair (a branch whose arms meet); keep every label.
                if g.has_edge(a, b):
                    g[a][b]["labels"].add(label)
                else:
                    g.add_edge(a, b, labels={label})
        return g

    def out_edges(self, node: int) -> list[tuple[int, int, str]]:
        return [e for e in self.edges if e[0] == node]


class TooLarge(Exception):
    pass


@dataclass
class _Frame:
    kind: str  # loop, switch, catch, finally
    break_to: int = -1
    continue_to: int = -1
    dispatch: int = -1  # catch: where an exception in the body goes
    label: str | None = None
    build: Callable[[int, "list[_Frame]"], int] | None = None  # finally: a fresh copy leading to `next`


def _named(node: Node | None) -> list[Node]:
    return [c for c in node.named_children if c.type != "comment"] if node is not None else []


class _Builder:
    def __init__(self, pf: ParsedFile) -> None:
        self.pf = pf
        self.js = pf.language in JS_FAMILY
        self.cfg = CFG(language="javascript" if self.js else "python")
        self.frames: list[_Frame] = []
        self.pending_label: str | None = None
        for kind in ("entry", "exit", "exit"):
            self.add(kind)

    # ------------------------------------------------------------------------------ plumbing

    def add(self, kind: str, node: Node | None = None, **extra: object) -> int:
        if len(self.cfg.nodes) >= MAX_NODES:
            raise TooLarge
        n = CNode(id=len(self.cfg.nodes), kind=kind)
        if node is not None:
            n.start_byte, n.end_byte, n.start_line = node.start_byte, node.end_byte, node.start_point[0] + 1
            n.skipped = tuple(self._skipped(node))
        for key, value in extra.items():
            setattr(n, key, value)
        self.cfg.nodes.append(n)
        return n.id

    def link(self, a: int, b: int, label: str) -> None:
        self.cfg.edges.append((a, b, label))

    def text(self, node: Node) -> str:
        return self.pf.text(node)

    def _walk(self, node: Node) -> Iterator[Node]:
        """The node and everything in it, without entering nested functions (their own graph)."""
        functions = JS_FUNCTIONS if self.js else PY_FUNCTIONS
        stack = [node]
        while stack:
            cur = stack.pop()
            yield cur
            if cur is not node and cur.type in functions:
                continue
            stack.extend(cur.children)

    def may_raise(self, node: Node) -> bool:
        calls = _JS_CALLS if self.js else _PY_CALLS
        return any(n.type in calls for n in self._walk(node))

    def _skipped(self, node: Node) -> Iterator[Span]:
        """Sub-expressions that run only sometimes: a call there is not a certain call."""
        for n in self._walk(node):
            t = n.type
            if self.js:
                if t == "binary_expression":
                    op = n.child_by_field_name("operator")
                    right = n.child_by_field_name("right")
                    if op is not None and right is not None and self.text(op) in ("&&", "||", "??"):
                        yield right.start_byte, right.end_byte
                elif t == "ternary_expression":
                    for field_name in ("consequence", "alternative"):
                        arm = n.child_by_field_name(field_name)
                        if arm is not None:
                            yield arm.start_byte, arm.end_byte
                elif t in JS_FUNCTIONS and n is not node:
                    yield n.start_byte, n.end_byte
            else:
                if t == "boolean_operator":
                    right = n.child_by_field_name("right")
                    if right is not None:
                        yield right.start_byte, right.end_byte
                elif t == "conditional_expression":
                    kids = n.named_children  # [value, condition, other]
                    for arm in (kids[0], kids[2]) if len(kids) == 3 else ():
                        yield arm.start_byte, arm.end_byte
                elif t in ("list_comprehension", "set_comprehension", "dictionary_comprehension", "generator_expression", "lambda"):
                    yield n.start_byte, n.end_byte

    def exc_dest(self, frames: list[_Frame]) -> int:
        """Where an exception raised with these frames active goes next."""
        if not frames:
            return EXIT_RAISE
        top = frames[-1]
        if top.kind == "catch":
            return top.dispatch
        if top.kind == "finally" and top.build is not None:
            return top.build(self.exc_dest(frames[:-1]), frames[:-1])
        return self.exc_dest(frames[:-1])

    def jump_dest(self, frames: list[_Frame], kind: str, label: str | None = None) -> int:
        """Where a return, break or continue goes, running every `finally` on the way."""
        if not frames:
            return EXIT_RETURN
        top, rest = frames[-1], frames[:-1]
        if kind != "return" and top.kind in ("loop", "switch") and (label is None or top.label == label):
            if kind == "break":
                return top.break_to
            if top.kind == "loop":
                return top.continue_to
        if top.kind == "finally" and top.build is not None:
            return top.build(self.jump_dest(rest, kind, label), rest)
        return self.jump_dest(rest, kind, label)

    def exc_edges(self, nid: int, node: Node) -> None:
        """An exception from this node, but only where a try or finally can see it."""
        if any(f.kind in ("catch", "finally") for f in self.frames) and self.may_raise(node):
            self.link(nid, self.exc_dest(self.frames), "exc")

    def under(self, frames: list[_Frame]) -> "_Scope":
        return _Scope(self, frames)

    # ------------------------------------------------------------------------------ sequences

    def block(self, stmts: list[Node], nxt: int) -> int:
        entry = nxt
        for s in reversed(stmts):
            entry = self.stmt(s, entry)
        return entry

    def body(self, node: Node | None, nxt: int) -> int:
        if node is None:
            return nxt
        if node.type in ("block", "statement_block"):
            return self.block(_named(node), nxt)
        return self.stmt(node, nxt)

    def stmt(self, n: Node, nxt: int) -> int:
        return self._js_stmt(n, nxt) if self.js else self._py_stmt(n, nxt)

    # ------------------------------------------------------------------------------ conditions

    def _strip(self, e: Node) -> Node:
        while True:
            if e.type in ("parenthesized_expression", "await", "await_expression") and e.named_children:
                inner = [c for c in e.named_children if c.type != "comment"]
                e = inner[0]
            elif e.type == "named_expression" and e.child_by_field_name("value") is not None:
                e = e.child_by_field_name("value")  # type: ignore[assignment]
            else:
                return e

    def _leaf_test(self, e: Node) -> tuple[Span | None, str | None, str]:
        """(call, name, meaning of "true") for one operand of a condition."""
        e = self._strip(e)
        kind = "value"
        if (not self.js and e.type == "comparison_operator") or (self.js and e.type == "binary_expression"):
            operands = e.named_children if not self.js else [c for c in (e.child_by_field_name("left"), e.child_by_field_name("right")) if c is not None]
            ops = [self.text(c) for c in e.children if not c.is_named]
            op_node = e.child_by_field_name("operator")
            op = " ".join(ops) if not self.js else (self.text(op_node) if op_node is not None else "")
            if len(operands) == 2:
                lit = next((o for o in operands if self.text(o) in _NONE_WORDS | _FALSE_WORDS | _TRUE_WORDS), None)
                if lit is not None and op in ("is", "==", "===", "is not", "!=", "!==", "!"):
                    word = self.text(lit)
                    other = operands[0] if lit is operands[1] else operands[1]
                    equal = op in ("is", "==", "===")
                    if word in _NONE_WORDS or word in _FALSE_WORDS:
                        kind = "is_none" if equal else "not_none"
                    else:  # == True
                        kind = "value" if equal else "unknown"
                    e = self._strip(other)
                else:
                    kind = "unknown"
            else:
                kind = "unknown"
        if e.type in ("call", "call_expression"):
            return (e.start_byte, e.end_byte), None, kind
        if e.type == "identifier":
            return None, self.text(e), kind
        return None, None, "unknown"

    def cond(self, e: Node, true_to: int, false_to: int) -> int:
        """Jumping code for a condition: returns the entry; `and`, `or` and `not` become edges."""
        inner = e
        while inner.type == "parenthesized_expression" and inner.named_children:
            inner = _named(inner)[0]
        t = inner.type
        literal = self.text(inner).strip()
        if literal in ("True", "true", "1"):  # `while True:` never skips its body
            return true_to
        if literal in ("False", "false", "0", "None", "null"):
            return false_to
        op_node = inner.child_by_field_name("operator")
        op = self.text(op_node) if op_node is not None else ""
        left, right = inner.child_by_field_name("left"), inner.child_by_field_name("right")
        if left is not None and right is not None and (
            (t == "boolean_operator" and op in ("and", "or")) or (t == "binary_expression" and op in ("&&", "||"))
        ):
            if op in ("and", "&&"):
                return self.cond(left, self.cond(right, true_to, false_to), false_to)
            return self.cond(left, true_to, self.cond(right, true_to, false_to))
        operand = inner.child_by_field_name("argument")
        if operand is not None and (t == "not_operator" or (t == "unary_expression" and op == "!")):
            return self.cond(operand, false_to, true_to)
        call, name, kind = self._leaf_test(inner)
        nid = self.add("cond", inner, test_call=call, test_name=name, test_kind=kind)
        self.link(nid, true_to, "true")
        self.link(nid, false_to, "false")
        self.exc_edges(nid, inner)
        return nid

    # ------------------------------------------------------------------------------ simple statements

    def _assignment(self, n: Node) -> tuple[str | None, Span | None]:
        """`name = call()`, `name = await call()`, `const name = call()`: the name and the call."""
        target: Node | None = None
        value: Node | None = None
        if n.type == "expression_statement":
            inner = _named(n)[0] if _named(n) else None
            if inner is not None and inner.type in ("assignment", "assignment_expression"):
                target, value = inner.child_by_field_name("left"), inner.child_by_field_name("right")
        elif n.type in ("lexical_declaration", "variable_declaration"):
            decls = [c for c in n.named_children if c.type == "variable_declarator"]
            if len(decls) == 1:
                target, value = decls[0].child_by_field_name("name"), decls[0].child_by_field_name("value")
        if target is None or value is None or target.type != "identifier":
            return None, None
        core = self._strip(value)
        span = (core.start_byte, core.end_byte) if core.type in ("call", "call_expression") else None
        return self.text(target), span

    def simple(self, n: Node, nxt: int, kind: str = "stmt") -> int:
        name, call = self._assignment(n)
        nid = self.add(kind, n, assigns=name, assign_call=call)
        self.link(nid, nxt, "next")
        self.exc_edges(nid, n)
        return nid

    def _return_kind(self, value: Node | None) -> str:
        """What a return gives back, as far as its text says: it decides whether a failure is a returned value."""
        if value is None:
            return "nothing"
        v = self._strip(value)
        text = self.text(v).strip()
        if text in ("None", "null", "undefined"):
            return "nothing"
        if text in ("False", "false", "0", "\"\"", "\'\'", "[]", "{}", "()"):
            return "false"
        if text in ("True", "true"):
            return "true"
        comparison = v.type in ("comparison_operator", "boolean_operator", "not_operator") or (
            v.type in ("binary_expression", "unary_expression")
            and (op := v.child_by_field_name("operator")) is not None
            and self.text(op) in ("===", "!==", "==", "!=", "<", ">", "<=", ">=", "&&", "||", "!", "instanceof", "in")
        )  # fmt: skip
        return "predicate" if comparison else "value"

    def _exit(self, n: Node, kind: str, dest: int, label: str) -> int:
        nid = self.add(kind, n)
        self.link(nid, dest, label)
        first = next(iter(_named(n)), None)
        if kind == "return":
            self.cfg.nodes[nid].returns = self._return_kind(first)
            self.exc_edges(nid, n)
        elif kind == "raise" and first is not None:
            m = re.match(r"(?:new\s+)?([\w.$]+)", self.text(first).strip())
            self.cfg.nodes[nid].raise_text = m.group(1) if m else ""
        return nid

    # ------------------------------------------------------------------------------ loops

    def _loop_frame(self, break_to: int, continue_to: int, kind: str = "loop") -> _Frame:
        frame = _Frame(kind, break_to=break_to, continue_to=continue_to, label=self.pending_label)
        self.pending_label = None
        return frame

    def _iterate(self, n: Node, head_expr: Node | None, body: Node | None, else_body: Node | None, nxt: int) -> int:
        """for-in / for-of: a header node that either enters the body or leaves."""
        frame_label = self.pending_label
        self.pending_label = None
        header = self.add("loop", head_expr if head_expr is not None else n)
        else_entry = self.body(else_body, nxt) if else_body is not None else nxt
        frame = _Frame("loop", break_to=nxt, continue_to=header, label=frame_label)
        with self.under([*self.frames, frame]):
            body_entry = self.body(body, header)
        self.link(header, body_entry, "true")
        self.link(header, else_entry, "false")
        self.exc_edges(header, head_expr if head_expr is not None else n)
        return header

    def _while(self, n: Node, cond: Node | None, body: Node | None, else_body: Node | None, nxt: int) -> int:
        frame_label = self.pending_label
        self.pending_label = None
        head = self.add("loop")
        else_entry = self.body(else_body, nxt) if else_body is not None else nxt
        frame = _Frame("loop", break_to=nxt, continue_to=head, label=frame_label)
        with self.under([*self.frames, frame]):
            body_entry = self.body(body, head)
        entry = self.cond(cond, body_entry, else_entry) if cond is not None else body_entry
        self.link(head, entry, "next")
        return head

    # ------------------------------------------------------------------------------ try

    def _try(self, n: Node, body: Node | None, handlers: list[tuple[Node | None, bool]], else_body: Node | None, final_body: Node | None, nxt: int) -> int:
        """handlers: (body, catches everything). Handlers may fall through, which is the point."""
        outer = list(self.frames)
        fin_frame: _Frame | None = None
        if final_body is not None:
            def copy(next_: int, frames: list[_Frame], fb: Node = final_body) -> int:
                return self._fin_copy(fb, next_, frames)

            fin_frame = _Frame("finally", build=copy)
        base = [*outer, fin_frame] if fin_frame is not None else outer
        after = self._fin_copy(final_body, nxt, outer) if final_body is not None else nxt
        with self.under(base):
            else_entry = self.body(else_body, after) if else_body is not None else after
            handler_entries = [self.body(h, after) for h, _ in handlers]
        if not handlers:
            with self.under(base):
                return self.body(body, else_entry)
        dispatch = self.add("join", typed_handlers=not any(catch_all for _, catch_all in handlers), handler_entries=tuple(handler_entries))
        for entry in handler_entries:
            self.link(dispatch, entry, "exc")
        if not any(catch_all for _, catch_all in handlers):
            self.link(dispatch, self.exc_dest(base), "exc")  # a typed handler may miss it
        with self.under([*base, _Frame("catch", dispatch=dispatch)]):
            return self.body(body, else_entry)

    def _fin_copy(self, final_body: Node | None, nxt: int, frames: list[_Frame]) -> int:
        with self.under(frames):
            return self.body(final_body, nxt)

    # ------------------------------------------------------------------------------ Python

    def _py_stmt(self, n: Node, nxt: int) -> int:
        t = n.type
        if t == "if_statement":
            else_entry = nxt
            for alt in reversed(n.children_by_field_name("alternative")):
                if alt.type == "else_clause":
                    else_entry = self.body(alt.child_by_field_name("body"), nxt)
                else:
                    cond = alt.child_by_field_name("condition")
                    consequence = self.body(alt.child_by_field_name("consequence"), nxt)
                    else_entry = self.cond(cond, consequence, else_entry) if cond is not None else consequence
            cond = n.child_by_field_name("condition")
            consequence = self.body(n.child_by_field_name("consequence"), nxt)
            return self.cond(cond, consequence, else_entry) if cond is not None else consequence
        if t == "for_statement":
            for_else = n.child_by_field_name("alternative")
            return self._iterate(n, n.child_by_field_name("right"), n.child_by_field_name("body"), for_else.child_by_field_name("body") if for_else is not None else None, nxt)
        if t == "while_statement":
            while_else = n.child_by_field_name("alternative")
            return self._while(n, n.child_by_field_name("condition"), n.child_by_field_name("body"), while_else.child_by_field_name("body") if while_else is not None else None, nxt)
        if t == "try_statement":
            handlers: list[tuple[Node | None, bool]] = []
            else_body = final_body = None
            for c in n.children:
                if c.type in ("except_clause", "except_group_clause"):
                    blocks = [k for k in c.named_children if k.type == "block"]
                    types = [k for k in c.named_children if k.type != "block"]
                    catch_all = not types or any(self.text(k).split(" as ")[0].strip() in _PY_CATCH_ALL for k in types)
                    handlers.append((blocks[-1] if blocks else None, catch_all))
                elif c.type == "else_clause":
                    else_body = c.child_by_field_name("body")
                elif c.type == "finally_clause":
                    final_body = next((k for k in c.named_children if k.type == "block"), None)
            return self._try(n, n.child_by_field_name("body"), handlers, else_body, final_body, nxt)
        if t == "with_statement":
            entry = self.body(n.child_by_field_name("body"), nxt)
            head = next((c for c in n.named_children if c.type == "with_clause"), n)
            nid = self.add("stmt", head)
            self.link(nid, entry, "next")
            self.exc_edges(nid, head)
            return nid
        if t == "match_statement":
            return self._py_match(n, nxt)
        if t == "return_statement":
            return self._exit(n, "return", self.jump_dest(self.frames, "return"), "jump")
        if t == "raise_statement":
            return self._exit(n, "raise", self.exc_dest(self.frames), "exc")
        if t == "break_statement":
            return self._exit(n, "jump", self.jump_dest(self.frames, "break"), "jump")
        if t == "continue_statement":
            return self._exit(n, "jump", self.jump_dest(self.frames, "continue"), "jump")
        if t == "assert_statement":
            parts = _named(n)
            test = parts[0] if parts else None
            if test is None:
                return self.simple(n, nxt)
            entry = self.cond(test, nxt, self.exc_dest(self.frames))
            self.cfg.nodes[entry].kind = "assert"
            return entry
        return self.simple(n, nxt)

    def _py_match(self, n: Node, nxt: int) -> int:
        head = self.add("stmt", n.child_by_field_name("subject") or n)
        body = n.child_by_field_name("body")
        irrefutable = False
        for case in _named(body):
            if case.type != "case_clause":
                continue
            pattern = next((c for c in case.named_children if c.type == "case_pattern"), None)
            consequence = self.body(case.child_by_field_name("consequence"), nxt)
            guard = case.child_by_field_name("guard")
            if guard is not None:
                inner = _named(guard)
                consequence = self.cond(inner[0], consequence, nxt) if inner else consequence
            elif pattern is not None and self.text(pattern).strip() == "_":
                irrefutable = True
            self.link(head, consequence, "case")
        if not irrefutable:
            self.link(head, nxt, "nomatch")
        self.exc_edges(head, n.child_by_field_name("subject") or n)
        return head

    # ------------------------------------------------------------------------------ JavaScript

    def _js_stmt(self, n: Node, nxt: int) -> int:
        t = n.type
        if t == "if_statement":
            alt = n.child_by_field_name("alternative")
            else_entry = nxt
            if alt is not None:
                inner = _named(alt)
                else_entry = self.body(inner[0], nxt) if inner else nxt
            consequence = self.body(n.child_by_field_name("consequence"), nxt)
            cond = n.child_by_field_name("condition")
            return self.cond(cond, consequence, else_entry) if cond is not None else consequence
        if t == "for_in_statement":
            return self._iterate(n, n.child_by_field_name("right"), n.child_by_field_name("body"), None, nxt)
        if t == "while_statement":
            return self._while(n, n.child_by_field_name("condition"), n.child_by_field_name("body"), None, nxt)
        if t == "do_statement":
            label = self.pending_label
            self.pending_label = None
            body_head = self.add("loop")
            cond = n.child_by_field_name("condition")
            test_entry = self.cond(cond, body_head, nxt) if cond is not None else nxt
            frame = _Frame("loop", break_to=nxt, continue_to=test_entry, label=label)
            with self.under([*self.frames, frame]):
                body_entry = self.body(n.child_by_field_name("body"), test_entry)
            self.link(body_head, body_entry, "next")
            return body_head
        if t == "for_statement":
            return self._js_for(n, nxt)
        if t == "labeled_statement":
            lab = n.child_by_field_name("label")
            self.pending_label = self.text(lab) if lab is not None else None
            body = n.child_by_field_name("body")
            return self.stmt(body, nxt) if body is not None else nxt
        if t == "try_statement":
            handler = n.child_by_field_name("handler")
            finalizer = n.child_by_field_name("finalizer")
            handlers = [(handler.child_by_field_name("body"), True)] if handler is not None else []
            return self._try(n, n.child_by_field_name("body"), handlers, None, finalizer.child_by_field_name("body") if finalizer is not None else None, nxt)
        if t == "switch_statement":
            return self._js_switch(n, nxt)
        if t == "return_statement":
            return self._exit(n, "return", self.jump_dest(self.frames, "return"), "jump")
        if t == "throw_statement":
            return self._exit(n, "raise", self.exc_dest(self.frames), "exc")
        if t in ("break_statement", "continue_statement"):
            target = n.child_by_field_name("label")
            kind = "break" if t == "break_statement" else "continue"
            return self._exit(n, "jump", self.jump_dest(self.frames, kind, self.text(target) if target is not None else None), "jump")
        if t == "statement_block":
            return self.block(_named(n), nxt)
        if t == "export_statement":
            decl = n.child_by_field_name("declaration")
            return self.stmt(decl, nxt) if decl is not None else nxt
        if t in ("empty_statement", "function_declaration", "class_declaration", "generator_function_declaration"):
            return nxt if t == "empty_statement" else self.simple(n, nxt)
        return self.simple(n, nxt)

    def _js_for(self, n: Node, nxt: int) -> int:
        label = self.pending_label
        self.pending_label = None
        head = self.add("loop")
        increment = n.child_by_field_name("increment")
        incr_entry = head
        if increment is not None:
            incr_entry = self.add("stmt", increment)
            self.link(incr_entry, head, "next")
            self.exc_edges(incr_entry, increment)
        frame = _Frame("loop", break_to=nxt, continue_to=incr_entry, label=label)
        with self.under([*self.frames, frame]):
            body_entry = self.body(n.child_by_field_name("body"), incr_entry)
        cond = n.child_by_field_name("condition")
        entry = body_entry if cond is None or cond.type == "empty_statement" else self.cond(cond, body_entry, nxt)
        self.link(head, entry, "next")
        init = n.child_by_field_name("initializer")
        if init is not None and init.type != "empty_statement":
            return self.stmt(init, head)
        return head

    def _js_switch(self, n: Node, nxt: int) -> int:
        head = self.add("stmt", n.child_by_field_name("value") or n)
        label = self.pending_label
        self.pending_label = None
        frame = _Frame("switch", break_to=nxt, label=label)
        body = n.child_by_field_name("body")
        cases = [c for c in _named(body) if c.type in ("switch_case", "switch_default")]
        entries: list[int] = []
        follow = nxt
        with self.under([*self.frames, frame]):
            for case in reversed(cases):
                stmts = [c for c in case.named_children if c is not case.child_by_field_name("value")]
                follow = self.block([s for s in stmts if s.type != "comment"], follow)
                entries.append(follow)
        for e in entries:
            self.link(head, e, "case")
        if not any(c.type == "switch_default" for c in cases):
            self.link(head, nxt, "nomatch")
        self.exc_edges(head, n.child_by_field_name("value") or n)
        return head


class _Scope:
    def __init__(self, builder: _Builder, frames: list[_Frame]) -> None:
        self.builder, self.frames, self.saved = builder, frames, builder.frames

    def __enter__(self) -> None:
        self.saved = self.builder.frames
        self.builder.frames = self.frames

    def __exit__(self, *exc: object) -> None:
        self.builder.frames = self.saved


# ----------------------------------------------------------------------------------------- public


def find_function(pf: ParsedFile, start_byte: int, end_byte: int) -> Node | None:
    """The function whose text is exactly this span (a decorated one may start at its decorators).

    Exact on purpose: a near miss would give one function another function's graph.
    """
    functions = JS_FUNCTIONS if pf.language in JS_FAMILY else PY_FUNCTIONS
    node: Node | None = pf.root.descendant_for_byte_range(start_byte, end_byte)
    while node is not None and node.end_byte <= end_byte + 1:
        candidate = node.child_by_field_name("definition") if node.type == "decorated_definition" else node
        if candidate is not None and candidate.type in functions and candidate.end_byte == end_byte and node.start_byte == start_byte:
            return candidate
        if node.start_byte < start_byte:
            return None
        node = node.parent
    return None


def build_cfg(pf: ParsedFile, function: Node) -> CFG | None:
    """The control-flow graph of one function body, or None when it is too large to model."""
    builder = _Builder(pf)
    body = function.child_by_field_name("body")
    if body is None:
        return None
    try:
        if body.type in ("block", "statement_block"):
            first = builder.block(_named(body), EXIT_RETURN)
        else:  # a lambda or concise arrow function: one expression, returned
            first = builder.simple(body, EXIT_RETURN)
            builder.cfg.expression_body = True
            builder.cfg.expression_returns = builder._return_kind(body)
    except TooLarge:
        return None
    builder.link(ENTRY, first, "next")
    return builder.cfg


def _step(node: CNode, edge: str) -> Step:
    return Step(node.start_byte, node.end_byte, node.start_line, node.kind, edge)


def _witness(cfg: CFG, g: "nx.DiGraph[int]", target: int) -> tuple[list[int], tuple[Step, ...]]:
    path: list[int] = nx.shortest_path(g, ENTRY, target)
    steps: list[Step] = []
    for a, b in zip(path, path[1:], strict=False):
        node = cfg.nodes[a]
        if node.start_byte >= 0:
            steps.append(_step(node, "/".join(sorted(g[a][b]["labels"]))))
    steps.append(_step(cfg.nodes[target], "reaches the protected call"))
    return path, tuple(steps)


def enforcement(cfg: CFG, check: Span, target: Span, raises: bool | None = None) -> Enforcement:
    """Does the check at `check` stop the call at `target` from running when it fails?

    `raises` is what the check does on failure: True if it raises (a `require_auth(...)` call used
    as a statement), False if it returns a falsy value, None if unknown. A check whose result is
    tested needs no `raises`. `check` and `target` are call spans, as the call graph records them.
    """
    c = cfg.node_at(check)
    t = cfg.node_at(target)
    if c is None or t is None:
        return Enforcement("unlocated", False, "the check or the protected call is not in this function's own code")
    g_all = cfg.graph()
    if not nx.has_path(g_all, ENTRY, t.id):
        return Enforcement("unreachable", True, "the protected call cannot be reached from the start of the function")
    if any(s <= check[0] and check[1] <= e for s, e in c.skipped):
        return Enforcement("conditional", False, "the check is in a part of the expression that runs only sometimes (right of and/or, a ternary arm)")

    # The branches that test this check's result, directly or through a variable.
    testers = [n for n in cfg.nodes if n.kind in ("cond", "assert") and n.test_call == check]
    if not testers and c.assign_call == check and c.assigns:
        reach = nx.descendants(g_all, c.id)
        testers = [n for n in cfg.nodes if n.kind in ("cond", "assert") and n.test_name == c.assigns and n.id in reach]
        if not testers and raises is not True:  # a check that raises needs no test of its result
            return Enforcement("assigned_not_tested", False, f"the result is stored in '{c.assigns}' and no condition after it tests that name")
    if testers:
        if any(n.test_kind == "unknown" for n in testers):
            return Enforcement("unclear_test", False, "the result is tested in an expression whose meaning is not read (not a plain truth, None or boolean test)")
        passes: set[tuple[int, int, str]] = set()
        for n in testers:
            allowed = "false" if n.test_kind == "is_none" else "true"
            passes |= {e for e in cfg.out_edges(n.id) if e[2] == allowed}
        via_assert = all(n.kind == "assert" for n in testers)
        how = "tested"
    else:
        if c.kind in ("cond", "assert"):
            return Enforcement("unclear_test", False, "the check is part of a larger condition whose meaning is not read")
        if raises is not True:
            return Enforcement("result_ignored", False, "the result is not tested and the check is not known to raise, so a failure changes nothing")
        if c.id == t.id:
            first = check[0] <= target[0] and target[1] <= check[1] or check[1] <= target[0]
            inside = target[0] <= check[0] and check[1] <= target[1]
            if inside or first:
                return Enforcement("enforced", True, "the check runs in the protected call's own statement before it")
            return Enforcement("same_statement", False, "the check and the protected call share a statement and the order is not clear")
        passes = {e for e in cfg.out_edges(c.id) if e[2] != "exc"}
        via_assert = False
        how = "raises"
    g = cfg.graph(frozenset(passes))
    if not nx.has_path(g, ENTRY, t.id):
        return Enforcement("enforced", True, f"every path to the protected call goes through the check's passing branch ({how})", (), via_assert)
    path, witness = _witness(cfg, g, t.id)
    if how == "raises":
        exc_from_check = {(x, y) for x, y, label in cfg.edges if label == "exc" and x == c.id}
        if any(edge in exc_from_check for edge in zip(path, path[1:], strict=False)):
            typed = any(cfg.nodes[i].typed_handlers for i in path)
            reason = "an exception from the check is caught by a handler that carries on to the protected call"
            if typed:
                reason += " (the handler names exception types, and whether it catches this one is not known)"
            return Enforcement("bypass_swallowed", False, reason, witness, maybe=typed)
        if c.id in path:
            return Enforcement("bypass_failure_continues", False, "execution goes on from the check to the protected call without the check having passed", witness)
        return Enforcement("bypass_skipped", False, "a path reaches the protected call without running the check", witness)
    if any(n.id in path for n in testers):
        return Enforcement("bypass_failure_continues", False, "when the check fails, execution continues to the protected call (no return or raise on the failing branch)", witness)
    return Enforcement("bypass_skipped", False, "a path reaches the protected call without testing the check's result", witness)


def function_facts(cfg: CFG) -> dict[str, int]:
    """Counts a reader of the graph can show without drawing it."""
    kinds = [n.kind for n in cfg.nodes]
    return {
        "statements": sum(k in ("stmt", "loop", "return", "raise", "jump", "assert") for k in kinds),
        "branches": sum(k in ("cond", "assert") for k in kinds),
        "loops": kinds.count("loop"),
        "early_exits": sum(1 for n in cfg.nodes if n.kind in ("return", "raise") and any(e[0] == n.id and e[1] in (EXIT_RETURN, EXIT_RAISE) for e in cfg.edges)),
        "raises": kinds.count("raise"),
        "asserts": kinds.count("assert"),
        "handlers": sum(1 for n in cfg.nodes if n.kind == "join" and any(e[0] == n.id and e[2] == "exc" for e in cfg.edges)),
    }


def failure_summary(cfg: CFG) -> dict[str, object]:
    """How a function behaves when it cannot do its job, from its own code.

    - `raises`: the exceptions its own `raise`/`throw` statements send out uncaught.
    - `returns`: how many of its returns give back nothing (including falling off the end), a false
      value, a true one, a comparison or boolean expression (`predicate`: it fails by returning false)
      or some other value.
    - `swallowing_handlers`: handlers from which no path ends in an uncaught raise, so the error stops
      there; `handlers` is how many there are. A handler that carries on to a later raise of its own
      is not counted as swallowing, which makes this a count of the clear cases.
    - `behaviour`: raises, returns_false (a false or None answer is how it says no), mixed (both),
      returns_nothing (a function that gives back nothing at all), or none_seen (no failure signal in
      its own code: it returns values and raises nothing).

    A call inside the function can still raise; that is the callee's behaviour, not read here. A
    typed handler (`except ValueError`) is not assumed to catch what is raised inside it, so a raise
    in such a `try` still counts as sent out.
    """
    g = cfg.graph()
    reach = nx.descendants(g, ENTRY) | {ENTRY}
    raises = sorted({n.raise_text or "(re-raised)" for n in cfg.nodes if n.kind == "raise" and n.id in reach and nx.has_path(g, n.id, EXIT_RAISE)})
    returns: Counter[str] = Counter(n.returns for n in cfg.nodes if n.kind == "return" and n.id in reach)
    if cfg.expression_body:
        returns[cfg.expression_returns] += 1
    elif any(b == EXIT_RETURN and cfg.nodes[a].kind != "return" and label != "exc" and a in reach for a, b, label in cfg.edges):
        returns["nothing"] += 1  # falls off the end
    handlers = swallowing = 0
    for n in cfg.nodes:
        if n.handler_entries and n.id in reach:
            for h in n.handler_entries:
                handlers += 1
                swallowing += not nx.has_path(g, h, EXIT_RAISE)
    success = returns["true"] + returns["value"]
    falsy_signal = returns["false"] + returns["predicate"] + (returns["nothing"] if success else 0)
    if raises and falsy_signal:
        behaviour = "mixed"
    elif raises:
        behaviour = "raises"
    elif falsy_signal:
        behaviour = "returns_false"
    elif returns["nothing"] and not success:
        behaviour = "returns_nothing"
    else:
        behaviour = "none_seen"
    return {"behaviour": behaviour, "raises": raises[:10], "returns": dict(sorted(returns.items())), "handlers": handlers, "swallowing_handlers": swallowing}


def raises_from_behaviour(behaviour: str) -> bool | None:
    """The `raises` argument of `enforcement` for a call to a function with this behaviour: True if it
    raises, False if it says no by returning a value, None when that is not clear (mixed, nothing seen)."""
    return {"raises": True, "returns_false": False}.get(behaviour)


def on_failure(cfg: CFG, call: Span) -> dict[str, object]:
    """What the function does when the call at `call` raises.

    - `propagates`: nothing in this function catches it (or every handler that can raises again).
    - `caught_and_stops`: it is caught and every handler ends the function (a raise or a return),
      so the code after the call does not run. `handler_returns` says what the handlers give back.
    - `caught_and_continues`: some handler rejoins the code the success path runs next, so execution
      carries on as if the call had worked: for a check, it fails open.
    `typed` is true when every handler names an exception type, so whether it catches this one is not
    known. `unlocated` when the call is not in this function's own code. Only raised errors are
    modelled: a call that fails by returning a value is the `enforcement` query's business.
    """
    node = cfg.node_at(call)
    if node is None:
        return {"status": "unlocated"}
    dispatches = [b for a, b, label in cfg.edges if a == node.id and label == "exc" and cfg.nodes[b].handler_entries]
    if not dispatches:
        return {"status": "propagates"}
    normal = cfg.graph(frozenset(e for e in cfg.edges if e[2] == "exc"))  # success and handler paths, no further errors
    entries = [h for d in dispatches for h in cfg.nodes[d].handler_entries]
    # Stop at loop heads: `except: continue` skips this item's work; reaching it again next time round is not carrying on.
    # A handler that itself starts with a loop (`except E: for t in ts: ...`) keeps that loop head: it is the handler's own code.
    normal.remove_nodes_from([n.id for n in cfg.nodes if n.kind == "loop" and n.id != node.id and n.id not in entries])
    after = nx.descendants(normal, node.id)
    rejoins = False
    returns: set[str] = set()
    reaches_raise = False
    for h in entries:
        down = nx.descendants(normal, h) | {h}
        if any(cfg.nodes[n].start_byte >= 0 and cfg.nodes[n].kind not in ("raise", "return") for n in down & after):
            rejoins = True
        returns |= {cfg.nodes[n].returns for n in down if cfg.nodes[n].kind == "return"}
        reaches_raise = reaches_raise or any(cfg.nodes[n].kind == "raise" for n in down)
    typed = all(cfg.nodes[d].typed_handlers for d in dispatches)
    if rejoins:
        status = "caught_and_continues"
    elif returns or not reaches_raise:
        status = "caught_and_stops"
    else:
        status = "propagates"
    return {"status": status, "typed": typed, "handler_returns": sorted(r for r in returns if r)}
