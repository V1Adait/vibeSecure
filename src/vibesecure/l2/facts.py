"""Engine `facts`: nodes whose stored facts meet a declared condition.

Much of what earlier stages learned sits as plain attributes on nodes: whether an agent loop is
bounded, whether a memory store is keyed by user, whether a secret-looking environment variable falls
back to empty, whether shared state is written without a lock. A check about one of these needs no
path query, only a condition. The playbook declares it:

    params:
      node_types: [Memory]                       # which kinds of node to look at
      when:                                      # every condition must hold
        - {path: attrs.tenancy.keyed_by_identity, op: in, value: [none, some]}
        - {path: attrs.written_by, op: present}
      message: "{name} is shared by every user ({attrs.tenancy.keyed_by_identity})"
      related: attrs.written_by[]                # ids to attach to the finding, optional
      confidence: 0.6                            # optional; `judge: true` sends rows to the judge

A path is dotted (`attrs.harness.controls.bounded`); `[]` after a name runs over a list
(`attrs.harness.segments[].max_trust`) and gives every value in it. The node is
`{id, type, name, attrs}`. The operations are fixed, so a playbook cannot run code:

- `present` / `absent`: the path leads to something that is not empty (empty means None, "", [] or {})
- `equals`, `not_equals`: some value equals / every present value differs (and one is present)
- `in`, `not_in`: some value is in the list / every present value is outside it (and one is present)
- `any_in`: some value is in the list; `none_in`: no value is (an absent path passes)
- `not_true`: no value is `true` (an absent path passes: it was never established)
- `gte`: some number is at least `value`

Nothing here follows a path between nodes (the other engines do); it reads one node at a time.
"""

import re
from pathlib import Path
from typing import Any

from pydantic import JsonValue

from vibesecure.graph.store import GraphStore
from vibesecure.l2.candidates import Candidate, CandidateRun
from vibesecure.schema.catalogue import CheckSpec

OPS = frozenset({"present", "absent", "equals", "not_equals", "in", "not_in", "any_in", "none_in", "not_true", "gte"})
EMPTY: tuple[object, ...] = (None, "", [], {})
_TEMPLATE = re.compile(r"\{([\w.\[\]]+)\}")


def values(obj: Any, path: str) -> list[Any]:
    """Every value the path leads to; an absent step gives none."""
    current: list[Any] = [obj]
    for part in path.split("."):
        flatten = part.endswith("[]")
        key = part[:-2] if flatten else part
        nxt: list[Any] = []
        for item in current:
            if isinstance(item, dict) and key in item:
                got = item[key]
            else:
                continue
            if flatten:
                nxt.extend(got if isinstance(got, list) else [])
            else:
                nxt.append(got)
        current = nxt
    return current


def _present(vs: list[Any]) -> list[Any]:
    return [v for v in vs if not any(v is e or (type(v) is type(e) and v == e) for e in EMPTY)]


def holds(cond: dict[str, JsonValue], node: dict[str, Any]) -> bool:
    op, path, want = str(cond.get("op")), str(cond.get("path")), cond.get("value")
    vs = _present(values(node, path))
    wants = want if isinstance(want, list) else [want]
    if op == "present":
        return bool(vs)
    if op == "absent":
        return not vs
    if op == "equals":
        return any(v == want for v in vs)
    if op == "not_equals":
        return bool(vs) and all(v != want for v in vs)
    if op == "in":
        return any(v in wants for v in vs)
    if op == "not_in":
        return bool(vs) and all(v not in wants for v in vs)
    if op == "any_in":
        return any(v in wants for v in vs)
    if op == "none_in":
        return not any(v in wants for v in vs)
    if op == "not_true":
        return not any(v is True for v in vs)
    if op == "gte":
        return any(isinstance(v, (int, float)) and not isinstance(v, bool) and isinstance(want, (int, float)) and v >= want for v in vs)
    return False


def validate_params(spec: CheckSpec) -> str:
    """What is wrong with the playbook's params, or an empty string. A bad condition must fail loudly, not match nothing."""
    when = spec.params.get("when")
    if not isinstance(when, list) or not when:
        return "`when` must be a non-empty list of conditions"
    for c in when:
        if not isinstance(c, dict) or str(c.get("op")) not in OPS or not isinstance(c.get("path"), str):
            return f"bad condition {c!r}: needs a `path` and an `op` from {sorted(OPS)}"
    if not isinstance(spec.params.get("node_types"), list) or not spec.params["node_types"]:
        return "`node_types` must be a non-empty list"
    return ""


def _render(template: str, node: dict[str, Any]) -> str:
    def one(m: re.Match[str]) -> str:
        vs = _present(values(node, m.group(1)))
        return ", ".join(str(v) for v in vs[:3]) if vs else "unknown"

    return _TEMPLATE.sub(one, template)


def run_facts(store: GraphStore, root: Path, spec: CheckSpec) -> CandidateRun:
    out = CandidateRun()
    problem = validate_params(spec)
    if problem:
        out.error = f"ValueError: {problem}"
        return out
    when = [c for c in spec.params["when"] if isinstance(c, dict)]  # type: ignore[union-attr]
    types = {str(t) for t in spec.params["node_types"]}  # type: ignore[union-attr]
    message = str(spec.params.get("message", "{name}"))
    related_path = spec.params.get("related")
    confidence = spec.params.get("confidence")
    for node in sorted((n for n in store.nodes() if n.type.value in types), key=lambda n: n.id):
        record = {"id": node.id, "type": node.type.value, "name": node.name, "attrs": node.attrs}
        if not all(holds(c, record) for c in when):
            continue
        related = tuple(str(v) for v in _present(values(record, str(related_path)))[:3]) if isinstance(related_path, str) else ()
        extra: dict[str, JsonValue] = {"engine": "facts", "facts": {str(c["path"]): [*[str(v) for v in _present(values(record, str(c["path"])))[:3]]] for c in when}}
        out.candidates.append(Candidate(
            spec, node.id, related, _render(message, record), spec.severity,
            float(confidence) if isinstance(confidence, (int, float)) else 0.7, judge=bool(spec.params.get("judge", False)), extra=extra,
        ))  # fmt: skip
    return out


__all__ = ["OPS", "holds", "run_facts", "validate_params", "values"]
