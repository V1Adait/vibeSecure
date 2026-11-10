"""Which unlabelled library calls a path could need a label for (coverage design step 3, decided 2026-11-09, option A).

A call's own label is what puts it on a path (as a sink, a source or a check), so the cut is made from what code knows
without that label. A call is asked about when:

1. a value that is not a constant reaches one of its arguments, or the object it is called on carries data from a
   parameter, another call or a field: it could be a sink, or a cleaner on a path;
2. a known path already passes through it (the tracer treats an unlabelled call as passing data on); or
3. its result is used at all (assigned, returned, passed on, called on): it could be a way in, like a model client or
   a fetch with a fixed prompt or address.

Not asked: calls whose arguments are all constants and whose result is thrown away. Those cannot be steered by anyone
and give nothing to anyone, so they cannot be on an attack path; they are counted per package in the report, never
hidden. Each label answered can add sinks and sources, and the next scan asks about the calls they newly reach.
Nothing here runs the repo's code: the files are parsed as text.
"""

from tree_sitter import Node as TsNode

from vibesecure.l1.harness.content import ContentTracer
from vibesecure.l1.labels import LabelResult
from vibesecure.l1.resolve.callgraph import CodeGraph, ExternalCall
from vibesecure.schema.graph import Edge

CALLS = frozenset({"call", "call_expression", "new_expression"})
WRAPPERS = frozenset({"await", "await_expression", "parenthesized_expression"})  # still the same value
STATEMENT = frozenset({"expression_statement"})
LITERALS = frozenset({"integer", "float", "true", "false", "none", "number", "null", "undefined", "regex"})
DATA = frozenset({"parameter", "operation", "field", "tool_result"})  # origins that are data, not text written in the code


def _call_node(cg: CodeGraph, x: ExternalCall) -> TsNode | None:
    pf = cg.parsed.get(x.file)
    node = pf.root.descendant_for_byte_range(x.start_byte, x.end_byte) if pf is not None else None
    while node is not None and not (node.type in CALLS and node.start_byte <= x.start_byte and node.end_byte >= x.end_byte):
        node = node.parent
    return node


def _result_used(node: TsNode) -> bool:
    parent = node.parent
    while parent is not None and parent.type in WRAPPERS:
        parent = parent.parent
    return parent is None or parent.type not in STATEMENT


def _constant(node: TsNode) -> bool:
    """Written as a constant: a number, a boolean, nothing, or a string with nothing put into it."""
    if node.type in LITERALS:
        return True
    if node.type == "string":
        return not any(c.type in ("interpolation", "template_substitution") for c in node.named_children)
    return False


def _value(node: TsNode) -> TsNode | None:
    if node.type in ("keyword_argument", "pair"):
        return node.child_by_field_name("value")
    return node


def _steered(cg: CodeGraph, tracer: ContentTracer, x: ExternalCall, node: TsNode) -> bool:
    """A value that is not a constant reaches an argument, or data reaches the object the call is made on."""
    args = node.child_by_field_name("arguments")
    for arg in [a for a in args.named_children if a.type != "comment"] if args is not None else []:
        value = _value(arg)
        if value is None or _constant(value):
            continue
        # A yes/no question: the trace stops at the first origin that is not written text.
        found = tracer.trace(x.file, x.caller, value.start_byte, value.end_byte, want=lambda o: o.kind != "text")
        if not found or any(o.kind != "text" for o in found):  # nothing found is not proof it is constant
            return True
    fn = node.child_by_field_name("function")
    obj = fn.child_by_field_name("object") if fn is not None and fn.type in ("attribute", "member_expression") else None
    if obj is not None:  # `Document(text=x).save()`: only data from somewhere counts; a client made from settings does not
        return any(o.kind in DATA for o in tracer.trace(x.file, x.caller, obj.start_byte, obj.end_byte, want=lambda o: o.kind in DATA))
    return False


def calls_a_path_needs(cg: CodeGraph, labels: LabelResult, flow_edges: list[Edge], tracer: ContentTracer) -> frozenset[tuple[str, int]]:
    """(file, end byte) of every unlabelled library call a path could need a label for."""
    on_path: dict[str, list[int]] = {}
    for e in flow_edges:
        steps = e.attrs.get("path")
        for st in steps if isinstance(steps, list) else []:
            at = st.get("start_byte") if isinstance(st, dict) else None
            if isinstance(st, dict) and isinstance(at, int):
                on_path.setdefault(str(st.get("file")), []).append(at)
    needed: set[tuple[str, int]] = set()
    for x in cg.externals:
        if x.via == "decorator" or labels.get(x) is not None:
            continue
        node = _call_node(cg, x)
        if (
            node is None
            or any(x.start_byte <= b < x.end_byte for b in on_path.get(x.file, ()))
            or _result_used(node)
            or _steered(cg, tracer, x, node)
        ):  # fmt: skip
            needed.add((x.file, x.end_byte))
    return frozenset(needed)


__all__ = ["calls_a_path_needs"]
