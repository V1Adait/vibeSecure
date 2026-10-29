"""Identity and tenancy (D9): who a request runs as, and whether what it touches is kept per user.

Three kinds of fact, all attributes on nodes that already exist (no new node or edge types), all
read from the code and none of them a verdict:

- **Entry points** (`identity` on the handler's function node): the guards the framework runs first;
  the parameters it fills in (candidates for the signed-in user); the identity checks
  (`auth_check`) and authorisation checks (`authorize`) in the handler or reachable from it or from
  its guards; and `identity_source`: `auth_check` (one is reachable), `dependency_only` (a guard or
  an injected parameter, but no identity check seen) or `none_seen`. Reaching a check is not
  proof it runs first or stops the request; the route-level engine decides that.
- **Store accesses** (`tenancy` on database, vector-store and file operations): the statement or
  call chain is read for names that stand for a user, tenant or owner (`user_id`, `ownerId`,
  `tenant`, `auth.uid()`, `session.user.id`...) and for a filter. `status`: `identity_filtered` (such a name
  is in a filter), `identity_mentioned` (it appears, for instance the owner column of an insert, but not in
  a filter), `filtered_other` (filtered by something else), `no_filter_seen`, or `unreadable` (the
  query is built where it cannot be read). The names are a convention, matched on identifiers only;
  a filter on a column that holds the user under another name reads as `filtered_other`.
- **Outbound calls** (`credential` on model, HTTP and MCP operations): the secret-looking environment
  variables read in the call's own function or at the top of its file. `scope: service` means the
  call very likely uses one key for every user (the app's own), `none_seen` that none was found.
  Whether the key is also given to a particular user is not known.

Memory stores summarise their accesses: `tenancy.keyed_by_identity` is `all`, `some`, `none` or
`unknown` over the reads and writes the memory node lists.
"""

import re
from collections import defaultdict, deque
from typing import Any

from vibesecure.l1.endpoints import EndpointDef
from vibesecure.l1.harness.flows import _dependency_params
from vibesecure.l1.operations import OperationGraph
from vibesecure.l1.parse import JS_FAMILY, ParsedFile
from vibesecure.l1.resolve.callgraph import CodeGraph
from vibesecure.l1.runtime_inputs import _SECRET_LIKE, EnvRead
from vibesecure.schema.graph import Edge, EdgeType, Node

STORE_OPERATIONS = frozenset({"db_read", "db_write", "vector_query", "vector_write", "file_read", "file_write"})
OUTBOUND_OPERATIONS = frozenset({"llm_call", "agent_run", "http_request", "mcp_client"})
REACH_DEPTH = 8
MAX_VISITED = 3000
MAX_TEXT = 3000
MAX_LISTED = 15

_TOKEN = re.compile(r"[A-Za-z_][\w]*(?:\.[A-Za-z_][\w]*)*(?:\(\))?")
_IDENTITY = re.compile(
    r"(?:^|[._])(?:user_?id|uid|owner(?:_?id)?|tenant(?:_?id)?|org(?:anization)?_?id|account_?id|workspace_?id|created_?by|principal|current_?user)(?:$|[._(])"
    r"|^auth\.uid\(\)$|(?:^|\.)user\.id$"
)  # fmt: skip
_FILTER = re.compile(r"(?i)\bwhere\b|\.eq\(|\.match\(|\.filter(?:_by)?\(|\.where\(|\bfilter\s*[=:]|\bnamespace\s*[=:]|\bcollection(?:_name)?\s*[=:]|\.in_\(|\.neq\(|\.is_\(")
_SQL_WHERE = re.compile(r"(?is)\bwhere\b(.*)")


def _listed(value: Any) -> list[Any]:
    return value if isinstance(value, list) else []


def _access_text(pf: ParsedFile, start: int, end: int) -> str:
    """The call and the chain it continues (`.from("t").select("*").eq("user_id", uid)`), as written."""
    node = pf.root.descendant_for_byte_range(start, end)
    while node is not None and (node.start_byte, node.end_byte) != (start, end):
        node = node.parent
    if node is None:
        return pf.source[start:end].decode("utf-8", errors="replace")[:MAX_TEXT]
    cur = node
    while cur.parent is not None:
        p = cur.parent
        member = p.type in ("attribute", "member_expression") and p.child_by_field_name("object") is cur
        called = p.type in ("call", "call_expression") and p.child_by_field_name("function") is cur
        if member or called or p.type in ("await", "await_expression", "parenthesized_expression"):
            cur = p
        else:
            break
    return pf.text(cur)[:MAX_TEXT]


def tenancy_of(text: str) -> dict[str, Any]:
    """Whether a statement or call chain mentions or filters by something that stands for a user."""
    tokens = _TOKEN.findall(text)
    refs = sorted({t for t in tokens if _IDENTITY.search(t.lower())})
    where = _SQL_WHERE.search(text)
    if where is not None:
        filtered = sorted({t for t in _TOKEN.findall(where.group(1)) if _IDENTITY.search(t.lower())})
        has_filter = True
    else:
        has_filter = bool(_FILTER.search(text))
        filtered = refs if has_filter else []
    quoted = bool(re.search(r"[\"'`]", text))
    if filtered:
        status = "identity_filtered"
    elif refs:
        status = "identity_mentioned"
    elif has_filter:
        status = "filtered_other"
    elif quoted:
        status = "no_filter_seen"
    else:
        status = "unreadable"
    return {"status": status, "identity_names": refs[:MAX_LISTED]}


def _reach(cg: CodeGraph, start: str) -> set[str]:
    callees: dict[str, set[str]] = defaultdict(set)
    for e in cg.edges:
        if e.kind != "decorator":
            callees[e.caller].add(e.callee)
    seen, queue = {start}, deque([(start, 0)])
    while queue and len(seen) < MAX_VISITED:
        fn, depth = queue.popleft()
        if depth < REACH_DEPTH:
            for nxt in callees.get(fn, ()):
                if nxt not in seen:
                    seen.add(nxt)
                    queue.append((nxt, depth + 1))
    return seen


def _function_at(cg: CodeGraph, file: str, line: int) -> str:
    """The smallest function (or class) containing this line, else the file's top-level code."""
    best = None
    for d in cg.by_file.get(file, ()):
        if d.kind != "module" and d.start_line <= line <= d.end_line and (best is None or d.end_line - d.start_line < best.end_line - best.start_line):
            best = d
    return best.id if best is not None else f"{file}::<module>"


def build_identity(
    cg: CodeGraph, operations: OperationGraph, endpoints: list[EndpointDef], edges: list[Edge], memories: list[Node], env_reads: list[EnvRead],
    roles: dict[str, str] | None = None,
) -> dict[str, dict[str, Any]]:  # fmt: skip
    roles = roles or {}
    """node id -> attributes to merge into that node."""
    updates: dict[str, dict[str, Any]] = {}
    ops_by_caller: dict[str, list[Node]] = defaultdict(list)
    nodes = {n.id: n for n in operations.nodes}
    caller_of: dict[str, str] = {}
    for e in operations.edges:
        if e.type == EdgeType.INVOKES and e.target in nodes and "operation" in e.attrs:
            ops_by_caller[e.source].append(nodes[e.target])
            caller_of[e.target] = e.source

    def checks(functions: set[str], kind: str) -> list[str]:
        return sorted({op.id for fn in functions for op in ops_by_caller.get(fn, ()) if op.attrs.get("operation") == kind})[:MAX_LISTED]

    # Entry points
    guards: dict[str, set[str]] = defaultdict(set)
    for e in edges:
        if e.type == EdgeType.GUARDED_BY:
            guards[e.source].add(e.target)
    for handler in sorted({ep.handler_id or f"{ep.file}::{ep.handler}" for ep in endpoints}):
        d = cg.definitions.get(handler)
        if d is None:
            continue
        pf = cg.parsed.get(d.file)
        injected = sorted(_dependency_params(cg, handler)) if pf is not None and pf.language not in JS_FAMILY else []
        reached = _reach(cg, handler)
        guard_reach = set().union(*(_reach(cg, g) for g in guards.get(handler, ()))) if guards.get(handler) else set()
        auth, authorize = checks(reached | guard_reach, "auth_check"), checks(reached | guard_reach, "authorize")
        # A guard the framework calls is never called by the repo's own code, so a role given to the guard itself counts here.
        auth = sorted({*auth, *(f for f in reached | guard_reach if roles.get(f) == "auth_check")})[:MAX_LISTED]
        authorize = sorted({*authorize, *(f for f in reached | guard_reach if roles.get(f) == "authorize")})[:MAX_LISTED]
        source = "auth_check" if auth else "dependency_only" if (guards.get(handler) or injected) else "none_seen"
        updates[handler] = {"identity": {
            "identity_source": source, "guards": sorted(guards.get(handler, ())), "injected_params": injected,
            "auth_checks": auth, "authorizations": authorize, "auth_checks_in_handler": checks({handler}, "auth_check"),
        }}  # fmt: skip

    # Store accesses and outbound calls
    secret_reads: dict[tuple[str, str], set[str]] = defaultdict(set)  # (file, function) -> secret-like env vars
    for r in env_reads:
        if _SECRET_LIKE.search(r.name):
            secret_reads[(r.file, _function_at(cg, r.file, r.start_line))].add(r.name)
    tenancy_status: dict[str, str] = {}
    for op in sorted(operations.nodes, key=lambda n: n.id):
        kind, span = op.attrs.get("operation"), op.evidence.span
        pf = cg.parsed.get(op.evidence.file)
        if kind in STORE_OPERATIONS and pf is not None and span is not None and span.start_byte is not None and span.end_byte is not None:
            t = tenancy_of(_access_text(pf, span.start_byte, span.end_byte))
            tenancy_status[op.id] = str(t["status"])
            updates.setdefault(op.id, {})["tenancy"] = t
        if kind in OUTBOUND_OPERATIONS:
            file, function = op.evidence.file, caller_of.get(op.id, op.id.split("#", 1)[0])
            names = sorted(secret_reads.get((file, function), set()) | secret_reads.get((file, f"{file}::<module>"), set()))
            updates.setdefault(op.id, {})["credential"] = {"scope": "service" if names else "none_seen", "env": names[:MAX_LISTED]}

    # Memory stores
    for m in memories:
        accesses = [str(a) for key in ("read_by", "written_by") for a in _listed(m.attrs.get(key))]
        statuses = [tenancy_status[a] for a in accesses if a in tenancy_status]
        keyed = [s in ("identity_filtered", "identity_mentioned") for s in statuses]
        summary = "unknown" if not keyed else "all" if all(keyed) else "some" if any(keyed) else "none"
        updates[m.id] = {"tenancy": {"keyed_by_identity": summary, "accesses": {a: tenancy_status[a] for a in sorted(accesses) if a in tenancy_status}}}
    return updates


__all__ = ["build_identity", "tenancy_of"]
