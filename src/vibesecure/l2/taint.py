"""Engine `taint`: outside input reaches a dangerous call with nothing that makes it safe for that call.

Facts it reads, all from earlier stages: the flow edges (`passes_untrusted_to`) with the full path
from a source to a labelled call, which arguments of the call the data reached, the call's label
(what its data arguments are, what makes it unsafe), and the cleaners: calls labelled `sanitise` or
`validate`, with what each neutralises (sql, html, shell, path, filename, url, prompt, other).

For each dangerous call (the playbook's `sinks`, each with the dangers that count for it):

1. Only a flow that reached an argument that matters counts. A value bound as a SQL parameter is not
   the SQL text; a path or command is. The argument comes from the call's label (`data_arguments`); a
   label that names none counts every argument, and the row goes to the judge.
2. Look along the path for cleaners. A `sanitise` that neutralises *this call's* danger cleans the
   flow and it is dropped. A sanitiser for another danger (an HTML escape in front of a SQL string)
   is reported as the wrong cleaner. A `validate` on the path, or in the call's function where the
   control-flow query proves every path to the call goes through it, narrows the input but does not
   say what is allowed: the judge reads the code. A call nothing can sanitise for (code execution,
   unsafe deserialisation) has no matching cleaner by definition.
3. The pack can say a call is only unsafe in some form (`shell=True`, a loader that is not a safe
   one). The call's literal arguments are read against that: unsafe as written keeps the severity;
   safe as written drops it a step and sends the row to the judge; not readable counts as unknown.

One row per dangerous call, with the sources, the danger, the path of the shortest flow, and a hint
for the fix. Trust decides the starting point: the playbook names which trusts count (the
model's own arguments to a tool are the other check's).
"""

from collections import defaultdict
from pathlib import Path
from typing import Any

from pydantic import JsonValue

from vibesecure.graph.store import GraphStore
from vibesecure.l2.candidates import Candidate, CandidateRun
from vibesecure.l2.pass_through import RAISES, _Graph, _names
from vibesecure.l1.resolve.controlflow import enforcement
from vibesecure.schema.catalogue import CheckSpec
from vibesecure.schema.finding import SEVERITY_RANK, Severity
from vibesecure.schema.graph import EdgeType, Node

CLEANERS = frozenset({"sanitise", "validate"})
RANK = {"uncleaned": 0, "wrong_cleaner": 1, "validated": 2, "validated_gate": 3}
DEFINITE = ("uncleaned", "wrong_cleaner")
MAX_PATH = 20
MAX_SOURCES = 3
ORDER = [Severity.INFO, Severity.LOW, Severity.MEDIUM, Severity.HIGH, Severity.CRITICAL]


def _strs(value: object) -> list[str]:
    """A JSON list as strings; anything else is an empty list."""
    return [str(v) for v in value] if isinstance(value, list) else []


def _down(severity: Severity) -> Severity:
    return ORDER[max(0, ORDER.index(severity) - 1)]


def _matches(reached: list[Any], wanted: list[str]) -> bool:
    for a in reached:
        if not isinstance(a, dict):
            continue
        keyword, position = a.get("keyword"), a.get("position")
        if (keyword is not None and str(keyword) in wanted) or (position is not None and str(position) in wanted):
            return True
    return False


def unsafe_as_written(op: Node) -> str:
    """`triggered`, `not_triggered`, `unknown` or `none_declared`: the pack's unsafe-when rules against the call's literal arguments."""
    rules = op.attrs.get("unsafe_args")
    if not isinstance(rules, list) or not rules:
        return "none_declared"
    arguments = op.attrs.get("arguments")
    given = [a for a in arguments if isinstance(a, dict)] if isinstance(arguments, list) else []
    results: list[str] = []
    for rule in rules:
        if not isinstance(rule, dict):
            continue
        name, when = str(rule.get("arg")), str(rule.get("when"))
        entry = next((a for a in given if a.get("keyword") == name or (name.isdigit() and a.get("position") == int(name))), None)
        if when == "always":
            results.append("triggered")
        elif when in ("true", "false"):
            if entry is None:
                results.append("not_triggered")
            elif entry.get("value_type") == "bool":
                results.append("triggered" if entry.get("value") is (when == "true") else "not_triggered")
            else:
                results.append("unknown")
        elif when == "not":
            values = set(_strs(rule.get("values")))
            if entry is None:
                results.append("triggered")
            elif entry.get("kind") == "literal" and entry.get("value_type") == "string":
                results.append("not_triggered" if str(entry.get("value")) in values else "triggered")
            else:
                results.append("unknown")
    if "triggered" in results:
        return "triggered"
    return "not_triggered" if results and all(r == "not_triggered" for r in results) else "unknown"


def cleaner_index(g: _Graph) -> dict[tuple[str, int], Node]:
    """Every call labelled `sanitise` or `validate`, by (file, end byte): the key a flow's path steps carry."""
    out: dict[tuple[str, int], Node] = {}
    for ops in g.ops.values():
        for op, _ in ops:
            span = op.evidence.span
            if op.attrs.get("operation") in CLEANERS and span is not None and span.end_byte is not None:
                out[(op.evidence.file, span.end_byte)] = op
    return out


def cleaners_on(steps: object, index: dict[tuple[str, int], Node]) -> list[Node]:
    """The cleaners a flow's path goes through, in path order."""
    if not isinstance(steps, list):
        return []
    return [index[(str(s.get("file")), s["end_byte"])] for s in steps if isinstance(s, dict) and isinstance(s.get("end_byte"), int) and (str(s.get("file")), s["end_byte"]) in index]


def neutralised_by(found: list[Node]) -> set[str]:
    """What the sanitisers among `found` neutralise (a validator narrows the input but neutralises nothing named)."""
    return {n for c in found if c.attrs.get("operation") == "sanitise" for n in _strs(c.attrs.get("neutralises"))}


def run_taint(store: GraphStore, root: Path, spec: CheckSpec) -> CandidateRun:
    out = CandidateRun()
    raw_sinks = spec.params.get("sinks")
    sinks: dict[str, dict[str, JsonValue]] = {k: v for k, v in raw_sinks.items() if isinstance(v, dict)} if isinstance(raw_sinks, dict) else {}
    hints = spec.params.get("hints") if isinstance(spec.params.get("hints"), dict) else {}
    trusts = _names(spec.params, "trusts", ["attacker", "external"])
    g = _Graph(store, root)
    cleaners = cleaner_index(g)
    owner = {op.id: fn for fn, ops in g.ops.items() for op, _ in ops}  # operation node -> the function that makes the call
    by_sink: dict[str, list[Any]] = defaultdict(list)
    for e in store.edges(EdgeType.PASSES_UNTRUSTED_TO):
        if e.attrs.get("sink_operation") in sinks and e.attrs.get("trust") in trusts and isinstance(e.attrs.get("path"), list):
            if str(e.attrs.get("kind")) in _strs(sinks[str(e.attrs["sink_operation"])].get("skip_kinds")):
                continue  # a kind of input the playbook says does not matter for this sink (a local file's text reaching a write)
            by_sink[e.target].append(e)

    for sink_id, edges in sorted(by_sink.items()):
        call = g.nodes.get(sink_id)
        if call is None or call.evidence.span is None or call.evidence.span.start_byte is None or call.evidence.span.end_byte is None:
            continue
        kind = str(call.attrs.get("operation"))
        cfg_sink = sinks.get(kind, {})
        dangers = set(_strs(cfg_sink.get("dangers")))
        wanted = _strs(call.attrs.get("data_arguments"))
        function = owner.get(sink_id, "")
        cfg = g.cfg(function) if function else None
        gates: list[Node] = []  # validators in the call's function that every path to the call goes through
        for v, _ in g.ops.get(function, ()):
            if v.attrs.get("operation") == "validate" and cfg is not None and v.evidence.span is not None and v.evidence.span.start_byte is not None and v.evidence.span.end_byte is not None:
                verdict = enforcement(cfg, (v.evidence.span.start_byte, v.evidence.span.end_byte), (call.evidence.span.start_byte, call.evidence.span.end_byte), RAISES.get(str(v.attrs.get("failure"))))
                if verdict.enforced and verdict.status == "enforced":
                    gates.append(v)
        rows: list[tuple[str, Any, list[Node]]] = []  # (status, edge, cleaners seen)
        for e in edges:
            if wanted and not _matches(e.attrs.get("arguments_reached") or [], wanted):
                continue  # the data reached the call, but not an argument that matters
            steps = e.attrs["path"]
            out.met |= {str(s["scope"]) for s in steps if isinstance(s, dict) and s.get("scope")}
            found = cleaners_on(steps, cleaners)
            neutralised = neutralised_by(found)
            if dangers and neutralised & dangers:
                continue  # cleaned for this call's danger
            if any(c.attrs.get("operation") == "sanitise" for c in found):
                rows.append(("wrong_cleaner", e, found))
            elif found:
                rows.append(("validated", e, found))
            elif gates:
                rows.append(("validated_gate", e, gates))
            else:
                rows.append(("uncleaned", e, []))
        if not rows:
            continue
        status, edge, seen = min(rows, key=lambda r: (RANK[r[0]], len(r[1].attrs["path"]), r[1].source))
        unsafe = unsafe_as_written(call)
        severity = Severity(str(cfg_sink.get("severity", "high")))
        if all(r[1].attrs.get("trust") == "external" for r in rows):
            severity = _down(severity)  # fetched content is a longer shot than a request
        definite = status in DEFINITE and bool(wanted) and unsafe != "not_triggered"
        if unsafe == "not_triggered" or (status in DEFINITE and not wanted):
            severity = _down(severity)
        sources = sorted({str(r[1].source).removesuffix("#source") for r in rows})
        kinds = sorted({str(r[1].attrs.get("kind")) for r in rows})
        arg = edge.attrs.get("arguments_reached")
        arg_text = ", ".join(f"argument {a['position']}" if a.get("position") is not None else f"'{a.get('keyword')}'" for a in arg if isinstance(a, dict)) if isinstance(arg, list) and arg else "an argument"
        danger_text = " and ".join(sorted(dangers)) if dangers else "this kind of call"
        tail = {
            "uncleaned": f"nothing on the way makes it safe for {danger_text}",
            "wrong_cleaner": f"it is cleaned for {' and '.join(sorted({n for c in seen for n in _strs(c.attrs.get('neutralises'))})) or 'something else'} but this call needs {danger_text}",
            "validated": "it is validated on the way, but a validator narrows the input without saying what is allowed",
            "validated_gate": "a validator stands in front of the call, but it narrows the input without saying what is allowed",
        }[status]
        if unsafe == "not_triggered":
            tail += "; the call is only unsafe in another form than the one written here"
        detail = f"{', '.join(kinds)} input ({'/'.join(sorted({str(r[1].attrs.get('trust')) for r in rows}))}) reaches the {kind} call {str(call.attrs.get('symbol', call.name))[:60]} through {arg_text}, and {tail}"
        extra: dict[str, JsonValue] = {
            "engine": "taint", "status": status, "dangers": [*sorted(dangers)], "sources": [*sources[:MAX_SOURCES]], "arguments": arg if isinstance(arg, list) else [],
            "unsafe_as_written": unsafe, "cleaners": [*sorted({c.id for c in seen})[:5]], "path_len": len(edge.attrs["path"]), "hint": str((hints or {}).get(kind, "")),  # type: ignore[union-attr]
            "path": [*edge.attrs["path"][:MAX_PATH]],
        }  # fmt: skip
        out.candidates.append(Candidate(
            spec, sink_id, tuple(sources[:MAX_SOURCES]), detail, severity,
            0.8 if definite and any(r[1].attrs.get("trust") == "attacker" for r in rows) else 0.7 if definite else 0.5, judge=not definite, extra=extra,
        ))  # fmt: skip
    out.candidates.sort(key=lambda c: (-SEVERITY_RANK[c.severity], c.subject))
    return out


__all__ = ["cleaner_index", "cleaners_on", "neutralised_by", "run_taint", "unsafe_as_written"]
