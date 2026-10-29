"""The harness record: one structured description of each model call (D8).

A check that asks "can untrusted text steer a model that can write to the database?" should read
one place, not stitch together prompts, flows, tools, memory and loops each time. Each labelled
model call (a model call or an agent run) gets a `harness` attribute:

- `segments`: per segment the call's input lands in (segments.py), its `sources` (what feeds it:
  the node it comes from, the content kind, the source kind and trust when the flow stage saw one,
  the operation for fetched content), the `trusts` present and the `max_trust`. Trust runs
  attacker > external > unknown > model > repo. `tainted_segments` lists the segments that take
  anything other than repo text.
- `tools`: the tools given to the call, each with its privilege, the defence kinds its code can
  reach and whether anything approves it.
- `memory`: stores that are read into the call's prompt, with who writes them and whether their
  accesses are keyed by a user (identity.py).
- `output`: where the answer goes: the sinks its output is traced to, each with the length of the
  path; and `in_function`, the function that makes the call.
- `controls`: the loop around it (bounded or not, its step limit, library-managed), and the gates
  that approve its tools.
- `settings`: arguments written as plain literals (`temperature=0`, `max_tokens=500`), with
  `model_is_literal` saying whether the model name is one. Secret-like values are already redacted.

It is assembled from what earlier stages put on the graph and adds no detection of its own. A part
that is missing there is missing here: a segment with no traced source is simply absent, and an
empty `tools` list means no tool was found, not that none exists.

One record per call. Grouping calls that are alike (one prompt template used from several places) is
left for when the report needs it.
"""

from collections import defaultdict
from typing import Any

from vibesecure.l1.harness.segments import SEGMENTS
from vibesecure.schema.graph import Edge, EdgeType, Node, NodeType

TRUST_ORDER = ("attacker", "external", "unknown", "model", "repo")
UNTRUSTED = frozenset({"attacker", "external", "unknown", "model"})
MODEL_OPERATIONS = frozenset({"llm_call", "agent_run"})
PROMPT_KEYS = frozenset({"system", "system_prompt", "instructions", "messages", "prompt", "input", "contents", "content", "query", "text", "history"})
MAX_SOURCES = 20
MAX_SETTINGS = 12


def _listed(value: Any) -> list[str]:
    return [str(v) for v in value] if isinstance(value, list) else []


def _max_trust(trusts: set[str]) -> str:
    return next((t for t in TRUST_ORDER if t in trusts), "repo")


def _segments(call: str, prompt_edges: list[Edge], flow_edges: list[Edge]) -> list[dict[str, Any]]:
    by_segment: dict[str, dict[str, dict[str, Any]]] = defaultdict(dict)
    for e in prompt_edges:
        a = e.attrs
        if e.source != call or e.type != EdgeType.READS_FROM or a.get("role") not in ("prompt", "context", "tool_result") or "segment" not in a:
            continue
        content = str(a.get("content", ""))
        entry = by_segment[str(a["segment"])].setdefault(e.target, {"from": e.target, "content": content, "trust": "repo" if content == "text" else "external" if content == "tool_result" else "unknown"})
        if a.get("operation"):
            entry["operation"] = a["operation"]
    for e in flow_edges:
        a = e.attrs
        if e.target != call or e.type != EdgeType.PASSES_UNTRUSTED_TO or "sink_operation" not in a or "segment" not in a:
            continue
        key = e.source.removesuffix("#source")  # a stored-data or fetched source is named after the operation that reads it
        entry = by_segment[str(a["segment"])].setdefault(key, {"from": key, "content": "value"})
        entry["kind"], entry["trust"] = a.get("kind"), a.get("trust")
    out: list[dict[str, Any]] = []
    for segment in SEGMENTS:
        sources = sorted(by_segment.get(segment, {}).values(), key=lambda s: str(s["from"]))
        if sources:
            trusts = {str(s["trust"]) for s in sources}
            out.append({"segment": segment, "sources": sources[:MAX_SOURCES], "trusts": sorted(trusts), "max_trust": _max_trust(trusts)})
    return out


def build_records(nodes: dict[str, Node], edges: list[Edge], memory_tenancy: dict[str, str] | None = None) -> dict[str, dict[str, Any]]:
    """call node id -> its harness record."""
    out_by: dict[tuple[str, EdgeType], list[Edge]] = defaultdict(list)
    in_by: dict[tuple[str, EdgeType], list[Edge]] = defaultdict(list)
    for e in edges:
        out_by[(e.source, e.type)].append(e)
        in_by[(e.target, e.type)].append(e)
    prompt_edges = [e for e in edges if e.type == EdgeType.READS_FROM]
    flow_edges = [e for e in edges if e.type == EdgeType.PASSES_UNTRUSTED_TO]
    memories = [n for n in nodes.values() if n.type == NodeType.MEMORY]
    records: dict[str, dict[str, Any]] = {}
    for call in sorted(nodes):
        node = nodes[call]
        if node.attrs.get("operation") not in MODEL_OPERATIONS:
            continue
        segments = _segments(call, prompt_edges, flow_edges)
        loops = sorted({e.source for e in in_by[(call, EdgeType.INVOKES)] if nodes.get(e.source) is not None and nodes[e.source].type == NodeType.CONTROL_LOOP}
                       | {f"{call}#loop"} & set(nodes))  # fmt: skip
        agents = sorted({f"{call}#agent"} & set(nodes))
        tool_ids = sorted({e.target for src in [call, *loops, *agents] for e in out_by[(src, EdgeType.DELEGATES_TO)] if nodes.get(e.target) is not None and nodes[e.target].type == NodeType.TOOL})
        tools = [{"id": t, "privilege": nodes[t].attrs.get("privilege", "none"), "needs_approval": bool(nodes[t].attrs.get("needs_approval")), "defences": nodes[t].attrs.get("defences", [])} for t in tool_ids]
        gates = sorted({e.source for t in tool_ids for e in in_by[(t, EdgeType.APPROVES)]})
        loop_attrs = nodes[loops[0]].attrs if loops else {}
        arguments = node.attrs.get("arguments")
        literals = {
            str(a["keyword"]): a["value"] for a in (arguments if isinstance(arguments, list) else ())
            if isinstance(a, dict) and a.get("kind") == "literal" and "value" in a and a.get("keyword") and str(a["keyword"]).casefold() not in PROMPT_KEYS
        }  # fmt: skip
        outputs = [
            {"to": e.target, "operation": e.attrs.get("sink_operation"), "path_len": e.attrs.get("path_len")}
            for e in out_by[(f"{call}#source", EdgeType.PASSES_UNTRUSTED_TO)] if "sink_operation" in e.attrs
        ]  # fmt: skip
        records[call] = {
            "segments": segments,
            "tainted_segments": [s["segment"] for s in segments if set(s["trusts"]) & UNTRUSTED],
            "tools": tools,
            "memory": [
                {"id": m.id, "name": m.name, "written_by": _listed(m.attrs.get("written_by"))[:10], "keyed_by_identity": (memory_tenancy or {}).get(m.id, "unknown")}
                for m in memories if call in _listed(m.attrs.get("read_into"))
            ],
            "output": {"in_function": call.split("#", 1)[0], "reaches": sorted(outputs, key=lambda o: str(o["to"]))},
            "controls": {
                "loop": loops[0] if loops else None, "bounded": loop_attrs.get("bounded"), "step_limit": loop_attrs.get("step_limit"),
                "managed_by_library": loop_attrs.get("managed_by_library"), "approval_gates": gates,
                "tools_without_approval": [t["id"] for t in tools if not t["needs_approval"]],
            },  # fmt: skip
            "settings": {
                "literals": dict(sorted(literals.items())[:MAX_SETTINGS]), "model_is_literal": isinstance(literals.get("model"), str),
                # every keyword the call writes, literal or not: what a "no limit set" check looks for
                "argument_names": sorted({str(a["keyword"]) for a in (arguments if isinstance(arguments, list) else ()) if isinstance(a, dict) and a.get("keyword")})[:40],
            },
        }
    return records
