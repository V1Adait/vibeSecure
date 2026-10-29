"""The defences inventory: what stands between the input and a model call, proven or only nearby.

For each model call, three lists, kept apart on purpose so a check never mistakes nearness for
protection:

- `on_path`: a defence the data passes through. A call labelled `sanitise`, `validate` and the like
  that appears as a step on a traced path into the call, so the value that reaches the model is the
  one it returned (`text = escape(text)`). Each says which segment and source the path carries and
  what it neutralises (sql, html, shell, path, filename, url, prompt). Whether `neutralises` fits
  the danger at the other end is for the check.
- `gates`: a defence in the same function as the call that is proven to stop the call when it fails:
  the control-flow query (`enforcement`) says every path to the call goes through the defence's
  passing branch, using what the defence does on failure (its label: raises, returns false).
- `nearby`: a defence in the call's function or in a function that calls it that is *not* proven
  to protect the call. Each says why: it comes after the call, a path skips it, its failure lets
  execution continue, its result is ignored, or it is in another function (not analysed here: the
  route-level engine composes functions).
- `none_found`: the kinds of defence (validate, sanitise, authorize, rate_limit, auth_check) that
  appear in neither `on_path` nor `gates`. It means none was found, not that none exists: a defence
  behind a call the graph could not resolve is not seen.

Defences are the labelled operations from the knowledge packs and the labelling stage. A repo
function that validates or authorises, but is not in a pack, is not seen until the role labelling
step (D10) names it. Tools get the same treatment in miniature: each lists the defence kinds its
code can reach (tools.py).
"""

from collections import defaultdict
from typing import Any

from vibesecure.l1.operations import OperationGraph
from vibesecure.l1.resolve.callgraph import CodeGraph
from vibesecure.l1.resolve.controlflow import CFG, build_cfg, enforcement, find_function
from vibesecure.schema.graph import Edge, EdgeType, Node

DEFENCE_OPS = frozenset({"validate", "sanitise", "authorize", "rate_limit", "sandbox", "auth_check"})
EXPECTED = ("validate", "sanitise", "authorize", "rate_limit", "auth_check")
MODEL_OPERATIONS = frozenset({"llm_call", "agent_run"})
MAX_LISTED = 15
RAISES = {"raises": True, "returns_false": False, "returns_nothing": False}


def _entry(op: Node) -> dict[str, Any]:
    neutralises = op.attrs.get("neutralises")
    return {"id": op.id, "operation": op.attrs.get("operation"), "neutralises": [str(n) for n in neutralises] if isinstance(neutralises, list) else [], "failure": op.attrs.get("failure", "unknown")}


def _span(node: Node) -> tuple[int, int] | None:
    s = node.evidence.span
    return (s.start_byte, s.end_byte) if s is not None and s.start_byte is not None and s.end_byte is not None else None


def build_defences(cg: CodeGraph, operations: OperationGraph, edges: list[Edge]) -> dict[str, dict[str, Any]]:
    """call node id -> its defences inventory."""
    defence_ops = [n for n in operations.nodes if n.attrs.get("operation") in DEFENCE_OPS]
    by_span = {(n.evidence.file, sp[1]): n for n in defence_ops if (sp := _span(n)) is not None}
    caller_of: dict[str, str] = {e.target: e.source for e in operations.edges if e.type == EdgeType.INVOKES and "operation" in e.attrs}
    in_function: dict[str, list[Node]] = defaultdict(list)
    for n in defence_ops:
        if n.id in caller_of:
            in_function[caller_of[n.id]].append(n)
    callers: dict[str, set[str]] = defaultdict(set)
    for c in cg.edges:
        if c.kind != "decorator":
            callers[c.callee].add(c.caller)
    flows: dict[str, list[Edge]] = defaultdict(list)  # call -> edges whose path ends at it
    for e in edges:
        a = e.attrs
        if "path" not in a:
            continue
        if e.type == EdgeType.PASSES_UNTRUSTED_TO and a.get("sink_operation") in MODEL_OPERATIONS:
            flows[e.target].append(e)
        elif e.type == EdgeType.READS_FROM and a.get("role") in ("prompt", "context", "tool_result"):
            flows[e.source].append(e)
    cfgs: dict[str, CFG | None] = {}

    def cfg_of(function: str) -> CFG | None:
        if function not in cfgs:
            d = cg.definitions.get(function)
            pf = cg.parsed.get(d.file) if d is not None else None
            fn = find_function(pf, d.start_byte, d.end_byte) if pf is not None and d is not None and d.kind == "function" else None
            cfgs[function] = build_cfg(pf, fn) if pf is not None and fn is not None else None
        return cfgs[function]

    out: dict[str, dict[str, Any]] = {}
    for call in operations.nodes:
        if call.attrs.get("operation") not in MODEL_OPERATIONS:
            continue
        function = caller_of.get(call.id, call.id.split("#", 1)[0])
        on_path: dict[tuple[str, str], dict[str, Any]] = {}
        for e in flows.get(call.id, ()):
            steps = e.attrs.get("path")
            for step in steps if isinstance(steps, list) else ():
                op = by_span.get((str(step.get("file")), step.get("end_byte"))) if isinstance(step, dict) else None  # type: ignore[arg-type]
                if op is not None:
                    source = e.source if e.type == EdgeType.PASSES_UNTRUSTED_TO else e.target
                    on_path.setdefault((op.id, str(e.attrs.get("segment", ""))), {**_entry(op), "segment": e.attrs.get("segment"), "source": source.removesuffix("#source")})
        gates: list[dict[str, Any]] = []
        nearby: list[dict[str, Any]] = []
        target = _span(call)
        cfg = cfg_of(function)
        for op in sorted(in_function.get(function, ()), key=lambda n: n.id):
            check = _span(op)
            if cfg is None or check is None or target is None:
                nearby.append({**_entry(op), "where": "same function", "status": "not_analysed", "reason": "the function's control flow could not be built"})
                continue
            verdict = enforcement(cfg, check, target, RAISES.get(str(op.attrs.get("failure"))))
            if verdict.enforced and verdict.status == "enforced":
                gates.append({**_entry(op), "via_assert": verdict.via_assert})
            else:
                nearby.append({**_entry(op), "where": "same function", "status": verdict.status, "reason": verdict.reason})
        for parent in sorted(callers.get(function, ())):
            for op in sorted(in_function.get(parent, ()), key=lambda n: n.id):
                nearby.append({**_entry(op), "where": f"caller {parent}", "status": "other_function", "reason": "in a function that calls this one; the route-level check composes functions"})
        proven = {str(d["operation"]) for d in [*on_path.values(), *gates]}
        out[call.id] = {
            "on_path": sorted(on_path.values(), key=lambda d: (str(d["id"]), str(d["segment"])))[:MAX_LISTED],
            "gates": gates[:MAX_LISTED], "nearby": nearby[:MAX_LISTED], "none_found": [k for k in EXPECTED if k not in proven],
        }
    return out


__all__ = ["DEFENCE_OPS", "build_defences"]
