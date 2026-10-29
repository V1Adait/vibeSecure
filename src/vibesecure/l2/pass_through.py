"""Engine `must_pass_through`: does a check really stand in front of the work, on every path?

The SQL check for a route asks whether an identity check can be *reached* from the route. That
cannot tell a check that runs first from one that runs after the work is done, is skipped on a
branch, lets the request carry on when it fails, or whose answer nobody reads. This engine asks the
harder question, per route and per risky operation it can reach:

1. Follow every call path from the route's handler to a function that makes the risky call.
2. In each function on the path, the thing to protect is the call to the next function (or the risky
   call itself). Take every check (a labelled identity check, or whatever the playbook names) made in
   that same function and run the control-flow query: take away the edges where the check lets the
   code continue, and see whether the protected call can still be reached (controlflow.enforcement).
3. A path is protected if a check in any function on it is proven to stop the work when it fails.

A route is a candidate when it does make a check somewhere (a route with none at all is the SQL
check's finding) but some path to risky work is not proven protected. The reason is the status the
query gave, with the path that gets past the check:

- `bypass_skipped`, `bypass_failure_continues`, `no_check_on_path`: definite; no model needed;
- `bypass_swallowed`, `result_ignored`, `conditional`, `unclear_test`, `assigned_not_tested`,
  `same_statement`: ambiguous; the judge reads the code;
- `not_analysed`, `unlocated`, `unreachable`: the code could not be read or the call is not in the
  function's own code; the path is left as unverified and is not reported (counted in the finding's
  neighbours, never turned into a verdict).

A framework guard that is itself an identity check (labelled, or reaching one) protects every path
of its route and the route is not a candidate. What a check does when it fails comes from its
label (raises, returns false), which comes from the code or the knowledge pack. Nothing here runs
the repo's code: the files are read as text and parsed.
"""

from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from pydantic import JsonValue

from vibesecure.graph.store import GraphStore
from vibesecure.l1.inventory import MAX_FILE_BYTES
from vibesecure.l1.parse import ParsedFile, parse_source
from vibesecure.l1.resolve.controlflow import CFG, Enforcement, build_cfg, enforcement, find_function
from vibesecure.l2.candidates import Candidate, CandidateRun
from vibesecure.schema.catalogue import CheckSpec
from vibesecure.schema.finding import Severity
from vibesecure.schema.graph import Edge, EdgeType, Node, NodeType

MAX_PATHS = 200
MAX_WITNESS = 12
DEFINITE = ("bypass_skipped", "bypass_failure_continues", "no_check_on_path")
AMBIGUOUS = ("bypass_swallowed", "result_ignored", "conditional", "unclear_test", "assigned_not_tested", "same_statement")
UNVERIFIED = frozenset({"not_analysed", "unlocated", "unreachable"})
RAISES = {"raises": True, "returns_false": False, "returns_nothing": False}
FUNCTIONS = (NodeType.FUNCTION, NodeType.HANDLER)
WORDS = {
    "bypass_skipped": "a path reaches {work} without running that check",
    "bypass_failure_continues": "when that check fails, execution carries on to {work}",
    "bypass_swallowed": "an error from that check is caught and execution carries on to {work}",
    "result_ignored": "the check's result is never looked at, so a failure changes nothing before {work}",
    "conditional": "that check only sometimes runs (it sits in an and/or or a ternary) before {work}",
    "unclear_test": "the check's result is tested in a way that could not be read before {work}",
    "assigned_not_tested": "the check's result is stored but no condition tests it before {work}",
    "same_statement": "the check and {work} share one statement and the order is not clear",
    "no_check_on_path": "this path reaches {work} with no check on it (the check is on another path)",
}  # fmt: skip


@dataclass
class _Pair:
    status: str
    frames: list[str]
    op: Node
    check: Node | None
    verdict: Enforcement | None
    frame: str = ""  # the function the check is in


def _names(params: dict[str, JsonValue], key: str, default: list[str]) -> frozenset[str]:
    value = params.get(key, default)
    return frozenset(str(v) for v in value) if isinstance(value, list) else frozenset(default)


class _Graph:
    def __init__(self, store: GraphStore, root: Path) -> None:
        self.root = root
        self.nodes = {n.id: n for n in store.nodes()}
        self.calls: dict[str, list[Edge]] = defaultdict(list)
        self.ops: dict[str, list[tuple[Node, Edge]]] = defaultdict(list)
        self.guards: dict[str, set[str]] = defaultdict(set)
        self.handler_of: dict[str, str] = {}
        for e in store.edges(EdgeType.INVOKES):
            src, tgt = self.nodes.get(e.source), self.nodes.get(e.target)
            if src is None or tgt is None:
                continue
            if src.type == NodeType.ENDPOINT and tgt.type in FUNCTIONS:
                self.handler_of[src.id] = tgt.id
            elif src.type in FUNCTIONS and "operation" in e.attrs and isinstance(tgt.attrs.get("operation"), str):
                self.ops[src.id].append((tgt, e))
            elif src.type in FUNCTIONS and tgt.type in FUNCTIONS and e.evidence.span is not None and e.evidence.span.start_byte is not None:
                self.calls[src.id].append(e)
        for e in store.edges(EdgeType.GUARDED_BY):
            self.guards[e.source].add(e.target)
        self._parsed: dict[str, ParsedFile | None] = {}
        self._cfg: dict[str, CFG | None] = {}

    # ---- code -----------------------------------------------------------------------------

    def _file(self, rel: str) -> ParsedFile | None:
        if rel not in self._parsed:
            try:
                data = (self.root / rel).read_bytes()
            except OSError:
                data = b""
            self._parsed[rel] = parse_source(rel, data) if data and len(data) <= MAX_FILE_BYTES else None
        return self._parsed[rel]

    def cfg(self, function: str) -> CFG | None:
        if function not in self._cfg:
            node = self.nodes.get(function)
            span = node.evidence.span if node is not None else None
            pf = self._file(node.evidence.file) if node is not None else None
            fn = find_function(pf, span.start_byte, span.end_byte) if pf is not None and span is not None and span.start_byte is not None and span.end_byte is not None else None
            self._cfg[function] = build_cfg(pf, fn) if pf is not None and fn is not None else None
        return self._cfg[function]

    # ---- reach ----------------------------------------------------------------------------

    def reach(self, start: str, depth: int) -> set[str]:
        seen, frontier = {start}, [start]
        for _ in range(depth):
            frontier = [e.target for f in frontier for e in self.calls.get(f, ()) if e.target not in seen]
            seen.update(frontier)
        return seen

    def work_paths(self, handler: str, risky: frozenset[str], depth: int) -> list[tuple[list[Edge], Node]]:
        """(call edges from the handler, the risky operation at the end), every path, capped."""
        out: list[tuple[list[Edge], Node]] = []

        def walk(fn: str, path: list[Edge], seen: set[str]) -> None:
            for op, _ in self.ops.get(fn, ()):
                if op.attrs.get("operation") in risky and len(out) < MAX_PATHS:
                    out.append((list(path), op))
            if len(path) >= depth:
                return
            for e in self.calls.get(fn, ()):
                if e.target not in seen and len(out) < MAX_PATHS:
                    seen.add(e.target)
                    path.append(e)
                    walk(e.target, path, seen)
                    path.pop()
                    seen.discard(e.target)

        walk(handler, [], {handler})
        return out

    def has_check(self, functions: set[str], kinds: frozenset[str]) -> bool:
        return any(op.attrs.get("operation") in kinds for f in functions for op, _ in self.ops.get(f, ()))

    def guard_checks(self, handler: str, kinds: frozenset[str], depth: int) -> bool:
        """A framework guard that is itself a check, or reaches one, runs before the handler."""
        for g in self.guards.get(handler, ()):
            node = self.nodes.get(g)
            role = node.attrs.get("role") if node is not None else None
            if isinstance(role, dict) and role.get("operation") in kinds:
                return True
            if self.has_check(self.reach(g, depth), kinds):
                return True
        return False

    # ---- one path -------------------------------------------------------------------------

    def judge_path(self, handler: str, path: list[Edge], op: Node, kinds: frozenset[str]) -> _Pair:
        frames = [handler, *(e.target for e in path)]
        op_span = op.evidence.span
        seen: list[tuple[Enforcement, Node, str]] = []
        for i, fn in enumerate(frames):
            span = (path[i].evidence.span if i < len(path) else op_span)
            if span is None or span.start_byte is None or span.end_byte is None:
                continue
            target = (span.start_byte, span.end_byte)
            for check, _ in self.ops.get(fn, ()):
                if check.attrs.get("operation") not in kinds or check.evidence.span is None:
                    continue
                cs = check.evidence.span
                if cs.start_byte is None or cs.end_byte is None:
                    continue
                cfg = self.cfg(fn)
                verdict = enforcement(cfg, (cs.start_byte, cs.end_byte), target, RAISES.get(str(check.attrs.get("failure")))) if cfg is not None else Enforcement("not_analysed", False, "the function's control flow could not be built")
                if verdict.enforced and verdict.status == "enforced":
                    return _Pair("enforced", frames, op, check, verdict, fn)
                seen.append((verdict, check, fn))
        if not seen:
            return _Pair("no_check_on_path", frames, op, None, None)
        definite = [t for t in seen if t[0].status not in UNVERIFIED]
        if not definite:
            return _Pair("unverified", frames, op, seen[0][1], seen[0][0], seen[0][2])
        order = [*DEFINITE, *AMBIGUOUS]
        verdict, check, where = min(definite, key=lambda t: order.index(t[0].status) if t[0].status in order else len(order))
        return _Pair(verdict.status, frames, op, check, verdict, where)

    def witness(self, frame: str, verdict: Enforcement | None) -> list[JsonValue]:
        file = self.nodes[frame].evidence.file if frame in self.nodes else ""
        steps = verdict.witness if verdict is not None else ()
        return [{"file": file, "line": s.line, "start_byte": s.start_byte, "end_byte": s.end_byte, "kind": s.kind, "edge": s.edge} for s in steps[:MAX_WITNESS]]


def _severity(ops: set[str]) -> Severity:
    if ops & {"shell", "code_exec", "deserialize"}:
        return Severity.CRITICAL
    if ops & {"db_write", "file_write", "vector_write", "llm_call", "agent_run", "mcp_client", "http_request", "secret_read", "queue"}:
        return Severity.HIGH
    return Severity.MEDIUM


def run_pass_through(store: GraphStore, root: Path, spec: CheckSpec) -> CandidateRun:
    out = CandidateRun()
    kinds = _names(spec.params, "check_operations", ["auth_check"])
    risky = _names(spec.params, "protected_operations", ["db_write", "db_read", "file_write", "file_read", "shell", "code_exec", "deserialize", "http_request", "llm_call", "agent_run", "mcp_client", "secret_read", "vector_write", "vector_query", "queue"])
    public = _names(spec.params, "public_words", [])
    configured = spec.params.get("max_depth")
    depth = configured if isinstance(configured, int) and not isinstance(configured, bool) else 8
    graph = _Graph(store, root)
    for endpoint_id, handler in sorted(graph.handler_of.items()):
        ep = graph.nodes[endpoint_id]
        path_text = str(ep.attrs.get("full_path") or ep.attrs.get("path") or "")
        if any(w in path_text.lower() for w in public):
            continue
        reach = graph.reach(handler, depth)
        out.met |= reach
        if graph.guard_checks(handler, kinds, depth) or not graph.has_check(reach, kinds):
            continue  # protected by a guard, or no check at all (the sql check's finding)
        pairs = [graph.judge_path(handler, p, op, kinds) for p, op in graph.work_paths(handler, risky, depth)]
        for fn in sorted(reach):  # an unresolved call in the code this route runs: the path may continue where we cannot see
            node = graph.nodes.get(fn)
            calls = node.attrs.get("unresolved_calls") if node is not None else None
            for c in calls[:3] if isinstance(calls, list) else ():
                if isinstance(c, dict) and len(out.blocked) < 40:
                    out.blocked.append((fn, ep.name, f"{c.get('callee')} (line {c.get('line')})"))
        bad = [p for p in pairs if p.status in (*DEFINITE, *AMBIGUOUS)]
        if not bad:
            out.unverified += any(p.status == "unverified" for p in pairs)
            continue
        order = [*DEFINITE, *AMBIGUOUS]
        worst = min(bad, key=lambda p: (order.index(p.status), len(p.frames), p.op.id))
        ops_hit = {str(p.op.attrs.get("operation")) for p in bad}
        work = ", ".join(sorted(ops_hit)) + " work"
        where = graph.nodes[worst.frames[0]].name if worst.check is None else (worst.check.attrs.get("repo_function") or worst.check.name)
        who = f"checks who is calling ({where})" if worst.check is not None else "has a check elsewhere"
        detail = f"{ep.name} {who}, but {WORDS[worst.status].format(work=work)}"
        definite = worst.status in DEFINITE
        extra: dict[str, JsonValue] = {
            "engine": "must_pass_through", "status": worst.status, "check": worst.check.id if worst.check is not None else "",
            "frames": [*worst.frames], "reaches": [*sorted({p.op.id for p in bad})[:10]], "paths_unprotected": len(bad), "paths_checked": len(pairs),
            "paths_unverified": sum(1 for p in pairs if p.status == "unverified"),
        }  # fmt: skip
        if worst.verdict is not None and worst.verdict.witness:
            extra["witness"] = graph.witness(worst.frame, worst.verdict)
            extra["check_in"] = worst.frame
        related = [handler, *([worst.check.id] if worst.check is not None else []), *sorted({p.op.id for p in bad})[:2]]
        out.candidates.append(Candidate(
            spec, endpoint_id, tuple(related), detail, _severity(ops_hit), 0.65 if worst.status == "no_check_on_path" else 0.75 if definite else 0.5,
            judge=not definite, extra=extra,
        ))  # fmt: skip
    return out


__all__ = ["run_pass_through"]
