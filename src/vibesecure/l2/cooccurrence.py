"""Engine `co_occurrence`: a model call that has every one of several conditions at once.

The playbook declares *legs*. A leg is a condition on the model call's harness record, and the call
is a candidate only when every leg is present. The shape this was built for is the "lethal
trifecta" for agents: the call has (1) content from outside the app in its context, (2) private data
in its context or within a tool's reach, and (3) a way to send data out. Each alone is ordinary; all
three together mean an attacker's text in (1) can make the model read (2) and carry it out through
(3), with no vulnerability in any single line of code.

What a leg can match, all read from the harness record and the nodes it points to:

- `trusts`, `source_operations`, `source_kinds`: a source feeding a segment of the call (its trust,
  the operation that fetched it, the kind of source the flow stage saw). Direct evidence.
- `tool_capabilities`: a tool of the call whose code can reach one of these operations. Indirect
  evidence: the model has to choose to use the tool. `exclude_approved_tools` ignores a tool that a
  person must approve first, which is what breaks a leg.
- `output_operations`: somewhere the model's own answer is traced to. Direct evidence.

A call whose every leg has direct evidence is definite. If any leg rests only on a tool, the row
goes to the judge and has lower confidence. Private data is *any* read from a database, vector
store, file or secret: the engine cannot know what is private in this app, so the row says what it
found and the store's per-user filter status is shown next to it. Nothing is sent to a model here.
"""

from pathlib import Path
from typing import Any, cast

from pydantic import JsonValue

from vibesecure.graph.store import GraphStore
from vibesecure.l2.candidates import Candidate, CandidateRun
from vibesecure.schema.catalogue import CheckSpec
from vibesecure.schema.finding import Severity
from vibesecure.schema.graph import Node

MAX_EVIDENCE = 4


def _list(value: object) -> list[str]:
    return [str(v) for v in value] if isinstance(value, list) else []


def _tenancy(node: Node | None) -> str:
    t = node.attrs.get("tenancy") if node is not None else None
    return str(t.get("status")) if isinstance(t, dict) else ""


def _leg(name: str, leg: dict[str, JsonValue], record: dict[str, Any], nodes: dict[str, Node]) -> tuple[list[str], list[str]]:
    """(direct evidence, tool-only evidence) for one leg."""
    trusts, ops, kinds = set(_list(leg.get("trusts"))), set(_list(leg.get("source_operations"))), set(_list(leg.get("source_kinds")))
    direct: list[str] = []
    for seg in record.get("segments", []) if (trusts or ops or kinds) else []:  # a leg that names no source criteria matches no source
        if not isinstance(seg, dict):
            continue
        for s in seg.get("sources", []):
            if not isinstance(s, dict) or s.get("content") == "text":
                continue  # text the repo wrote is nobody's private data and nobody's attack
            if trusts and s.get("trust") not in trusts:
                continue
            by_what = bool(ops or kinds)
            if by_what and not (s.get("operation") in ops or s.get("kind") in kinds):
                continue
            node = nodes.get(str(s.get("from")))
            hint = _tenancy(node)
            what = s.get("kind") or s.get("operation") or s.get("content")
            direct.append(f"{what} into {seg.get('segment')}" + (f" (store {hint.replace('_', ' ')})" if hint and by_what else ""))
    for r in record.get("output", {}).get("reaches", []) if isinstance(record.get("output"), dict) else []:
        if isinstance(r, dict) and r.get("operation") in set(_list(leg.get("output_operations"))):
            direct.append(f"the answer is passed to {r.get('operation')}")
    via_tool: list[str] = []
    caps = set(_list(leg.get("tool_capabilities")))
    for t in record.get("tools", []):
        if not isinstance(t, dict) or (leg.get("exclude_approved_tools") and t.get("needs_approval")):
            continue
        tool = nodes.get(str(t.get("id")))
        hit = sorted(caps & set(_list(tool.attrs.get("capabilities") if tool is not None else None)))
        if hit:
            via_tool.append(f"tool {tool.name if tool is not None else t.get('id')} can reach {', '.join(hit)}")
    return sorted(dict.fromkeys(direct)), sorted(dict.fromkeys(via_tool))


def run_co_occurrence(store: GraphStore, root: Path, spec: CheckSpec) -> CandidateRun:
    out = CandidateRun()
    raw = spec.params.get("legs")
    legs: dict[str, dict[str, JsonValue]] = {k: v for k, v in raw.items() if isinstance(v, dict)} if isinstance(raw, dict) else {}
    if not legs:
        return out
    nodes = {n.id: n for n in store.nodes()}
    for call in sorted((n for n in nodes.values() if isinstance(n.attrs.get("harness"), dict) and n.attrs.get("operation") in ("llm_call", "agent_run")), key=lambda n: n.id):
        record = cast(dict[str, Any], call.attrs["harness"])
        found: dict[str, tuple[list[str], list[str]]] = {name: _leg(name, leg, record, nodes) for name, leg in legs.items()}
        if any(not d and not t for d, t in found.values()):
            continue  # a leg is missing: ordinary
        parts = [f"{legs[n].get('label', n)}: " + "; ".join([*d, *t][:MAX_EVIDENCE]) for n, (d, t) in found.items()]
        definite = all(d for d, _ in found.values())
        tools = sorted({str(t.get("id")) for t in record.get("tools", []) if isinstance(t, dict)})
        extra: dict[str, JsonValue] = {
            "engine": "co_occurrence", "legs": {n: [*d, *t] for n, (d, t) in found.items()}, "direct_legs": [n for n, (d, _) in found.items() if d],
            "tool_only_legs": [n for n, (d, t) in found.items() if t and not d],
        }  # fmt: skip
        out.candidates.append(Candidate(
            spec, call.id, tuple(tools[:3]), "this model call has all of: " + " | ".join(parts), Severity(str(spec.params.get("severity", spec.severity.value))),
            0.8 if definite else 0.55, judge=not definite, extra=extra,
        ))  # fmt: skip
    return out


__all__ = ["run_co_occurrence"]
