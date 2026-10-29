"""Tools as full objects: what a tool is called, says it does, takes, can reach and who approves it (D8).

A tool node used to say only which function it runs. Each now carries:

- `description`: what the author told the model the tool does: a `description` given where the tool
  is defined, else the function's docstring (Python) or doc comment (JavaScript/TypeScript). It is
  text the model reads, so it is part of the prompt; it is stored as the repo's own words, capped.
  `description_source` says which.
- `parameters`: the tool function's declared parameters, from the request and tool schema pass
  (name, type, required, and the schema class when the annotation names one).
- `privilege`: the strongest thing the tool's code can reach, found by following the call graph
  from the tool function to the labelled operations it calls: `execute` (a shell, code run or
  unsafe deserialisation), `write` (a database, file, vector store or queue write), `network` (an
  outbound request or MCP call), `read` (a database, file, vector or secret read) or `none`. Also
  `capabilities` (the operation kinds reached) and `reaches` (up to ten operation nodes, strongest
  first), and `defences`, the kinds of defence (validate, sanitise, authorize, rate_limit,
  sandbox, auth_check) its code can reach. Reaching one is not proof it protects the tool. A call the
  graph could not resolve is not followed, so a tool can reach more than this says; the gap ledger
  lists unresolved calls.
- `approved_by` and `needs_approval`: the gates and routes that approve a call to this tool before
  it runs (an `approves` edge to it). Empty means nothing in the code asks anyone.

Nothing here decides whether a tool is over-privileged: that depends on what the app is for, and is
for the checks.
"""

import re
from collections import defaultdict, deque
from typing import Any

from vibesecure.l1.harness.defences import DEFENCE_OPS
from vibesecure.l1.harness.inputs import ParamInputs
from vibesecure.l1.operations import OperationGraph
from vibesecure.l1.parse import JS_FAMILY
from vibesecure.l1.resolve.callgraph import CodeGraph
from vibesecure.l1.resolve.controlflow import find_function
from vibesecure.schema.graph import Edge, EdgeType, Node, NodeType

MAX_DESCRIPTION = 300
MAX_PARAMETERS = 20
MAX_REACHES = 10
MAX_VISITED = 3000
TIERS = (
    ("execute", frozenset({"shell", "code_exec", "deserialize"})),
    ("write", frozenset({"db_write", "file_write", "vector_write", "queue"})),
    ("network", frozenset({"http_request", "mcp_client", "mcp_server"})),
    ("read", frozenset({"db_read", "file_read", "vector_query", "secret_read"})),
)  # fmt: skip
RANK = {name: len(TIERS) - i for i, (name, _) in enumerate(TIERS)}


def _squash(text: str) -> str:
    return " ".join(text.split())[:MAX_DESCRIPTION]


def _docstring(cg: CodeGraph, function: str) -> str:
    d = cg.definitions.get(function)
    pf = cg.parsed.get(d.file) if d is not None else None
    fn = find_function(pf, d.start_byte, d.end_byte) if pf is not None and d is not None else None
    if pf is None or fn is None:
        return ""
    if pf.language not in JS_FAMILY:
        body = fn.child_by_field_name("body")
        first = body.named_children[0] if body is not None and body.named_children else None
        string = first.named_children[0] if first is not None and first.type == "expression_statement" and first.named_children else None
        return _squash(pf.text(string).strip("\"' \n")) if string is not None and string.type == "string" else ""
    anchor = fn
    while anchor.parent is not None and anchor.parent.type in ("export_statement", "variable_declarator", "lexical_declaration", "pair"):
        anchor = anchor.parent
    comment = anchor.prev_named_sibling
    if comment is not None and comment.type == "comment" and pf.text(comment).startswith("/**"):
        return _squash(re.sub(r"^\s*\*+\s?", "", pf.text(comment).strip("/* \n"), flags=re.M))
    return ""


def _literal_description(op: Node | None) -> str:
    """A `description` literal given where the tool is defined (`tool({ description: "..." })`)."""
    arguments = op.attrs.get("arguments") if op is not None else None
    for a in arguments if isinstance(arguments, list) else ():
        if isinstance(a, dict) and a.get("keyword") == "description" and a.get("kind") == "literal" and a.get("value_type") == "string":
            return _squash(str(a.get("value", "")))
    return ""


def _reachable(cg: CodeGraph, start: str) -> set[str]:
    callees: dict[str, set[str]] = defaultdict(set)
    for e in cg.edges:
        if e.kind != "decorator":
            callees[e.caller].add(e.callee)
    seen, queue = {start}, deque([start])
    while queue and len(seen) < MAX_VISITED:
        for nxt in callees.get(queue.popleft(), ()):
            if nxt not in seen:
                seen.add(nxt)
                queue.append(nxt)
    return seen


def _privilege(cg: CodeGraph, function: str, ops_by_caller: dict[str, list[Node]]) -> dict[str, Any]:
    reached = [op for fn in sorted(_reachable(cg, function)) for op in ops_by_caller.get(fn, ())]
    kinds = sorted({str(op.attrs.get("operation")) for op in reached})
    tier = next((name for name, members in TIERS if members & set(kinds)), "none")
    ordered = sorted(reached, key=lambda op: (-max((RANK[n] for n, m in TIERS if str(op.attrs.get("operation")) in m), default=0), op.id))
    return {"privilege": tier, "defences": [k for k in kinds if k in DEFENCE_OPS], "capabilities": [k for k in kinds if any(k in m for _, m in TIERS)], "reaches": [op.id for op in ordered if any(str(op.attrs.get("operation")) in m for _, m in TIERS)][:MAX_REACHES]}


def enrich_tools(
    cg: CodeGraph, tools: list[Node], operations: OperationGraph, approvals: list[Edge], params: ParamInputs,
) -> list[Node]:  # fmt: skip
    ops_by_caller: dict[str, list[Node]] = defaultdict(list)
    nodes = {n.id: n for n in operations.nodes}
    for e in operations.edges:
        if e.type == EdgeType.INVOKES and e.target in nodes and "operation" in e.attrs:
            ops_by_caller[e.source].append(nodes[e.target])
    defined_by: dict[str, Node] = {}  # tool id -> the call that defined it
    for e in operations.edges:
        if e.type == EdgeType.DELEGATES_TO and e.source in nodes:
            defined_by.setdefault(e.target, nodes[e.source])
    approved: dict[str, list[str]] = defaultdict(list)
    for e in approvals:
        if e.type == EdgeType.APPROVES:
            approved[e.target].append(e.source)
    declared: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for n in params.nodes:
        if n.attrs.get("kind") == "tool_param":
            entry: dict[str, Any] = {"name": n.attrs["param"], "type": n.attrs["type"], "required": n.attrs["required"]}
            if "schema_class" in n.attrs:
                entry["schema_class"] = n.attrs["schema_class"]
            declared[str(n.attrs["function"])].append(entry)

    out: list[Node] = []
    for tool in sorted((t for t in tools if t.type == NodeType.TOOL), key=lambda t: t.id):
        function = str(tool.attrs.get("function", ""))
        if function not in cg.definitions:
            continue
        literal = _literal_description(defined_by.get(tool.id))
        doc = "" if literal else _docstring(cg, function)
        attrs: dict[str, Any] = {
            **tool.attrs, "description": literal or doc, "description_source": "definition" if literal else ("docstring" if doc else "none"),
            "parameters": declared.get(function, [])[:MAX_PARAMETERS], **_privilege(cg, function, ops_by_caller),
            "approved_by": sorted(set(approved.get(tool.id, ()))), "needs_approval": bool(approved.get(tool.id)),
        }  # fmt: skip
        out.append(tool.model_copy(update={"attrs": attrs}))
    return out
