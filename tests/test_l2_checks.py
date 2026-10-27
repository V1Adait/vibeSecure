"""The three catalogue queries, on small hand-built graphs: what is a candidate and what is not."""

from typing import Any

import pytest

from vibesecure.graph.sqlite_store import SqliteGraphStore
from vibesecure.l2.candidates import Candidate, run_query
from vibesecure.l2.catalogue_loader import load_catalogue
from vibesecure.schema.catalogue import CheckSpec
from vibesecure.schema.evidence import Evidence, ResolvedBy, SyntaxSpan
from vibesecure.schema.graph import Edge, EdgeType, Node, NodeType


def spec(check_id: str) -> CheckSpec:
    return next(s for s in load_catalogue() if s.id == check_id)


class G:
    """A tiny graph builder."""

    def __init__(self) -> None:
        self.store = SqliteGraphStore()

    def node(self, node_id: str, type_: NodeType, name: str = "", file: str = "a.ts", line: int = 1, **attrs: Any) -> "G":
        ev = Evidence(file=file, start_line=line, end_line=line, span=SyntaxSpan(node_type="x", start_byte=0, end_byte=1), extraction_method="t")
        self.store.upsert_node(Node(id=node_id, type=type_, name=name or node_id, evidence=ev, confidence=1.0, resolved_by=ResolvedBy.STATIC, attrs=attrs))
        return self

    def edge(self, source: str, target: str, type_: EdgeType, **attrs: Any) -> "G":
        ev = Evidence(file="a.ts", start_line=1, end_line=1, span=SyntaxSpan(node_type="x", start_byte=0, end_byte=1), extraction_method="t")
        self.store.upsert_edge(Edge(source=source, target=target, type=type_, evidence=ev, confidence=1.0, resolved_by=ResolvedBy.STATIC, attrs=attrs))
        return self

    def run(self, check_id: str) -> list[Candidate]:
        out = run_query(self.store, spec(check_id))
        assert not out.error, out.error
        return out.candidates


# ----------------------------------------------------------------------------- route-without-auth


def route(g: G, name: str, path: str, method: str = "POST", ops: tuple[str, ...] = ("db_write",)) -> str:
    """An endpoint, its handler, and the labelled calls the handler makes."""
    ep, h = f"ep:{name}", f"h:{name}"
    g.node(ep, NodeType.ENDPOINT, f"{method} {path}", method=method, path=path, full_path=path)
    g.node(h, NodeType.HANDLER, name)
    g.edge(ep, h, EdgeType.INVOKES)
    for op in ops:
        g.node(f"{h}#{op}", NodeType.OPERATION, op, operation=op)
        g.edge(h, f"{h}#{op}", EdgeType.INVOKES)
    return ep


def test_a_route_with_no_guard_that_writes_is_a_finding_without_a_judge() -> None:
    g = G()
    route(g, "delete", "/api/notes/:id", "DELETE")
    (c,) = g.run("route-without-auth")
    assert c.subject == "ep:delete" and c.related == ("h:delete",) and c.judge is False
    assert c.severity.value == "high" and c.confidence == 0.8 and "has no authentication check" in c.detail and "db_write" in c.detail


def test_a_route_that_reaches_a_shell_is_critical() -> None:
    g = G()
    route(g, "run", "/api/run", ops=("shell",))
    assert g.run("route-without-auth")[0].severity.value == "critical"


def test_a_guard_that_reaches_an_identity_check_makes_the_route_authenticated() -> None:
    g = G()
    route(g, "me", "/api/me")
    g.node("fn:requireUser", NodeType.FUNCTION).node("op:verify", NodeType.OPERATION, operation="auth_check")
    g.edge("h:me", "fn:requireUser", EdgeType.GUARDED_BY).edge("fn:requireUser", "op:verify", EdgeType.INVOKES)
    assert g.run("route-without-auth") == []


def test_a_guard_two_calls_away_from_the_identity_check_still_counts() -> None:
    g = G()
    route(g, "me", "/api/me")
    g.node("fn:mw", NodeType.FUNCTION).node("fn:session", NodeType.FUNCTION).node("op:verify", NodeType.OPERATION, operation="auth_check")
    g.edge("h:me", "fn:mw", EdgeType.GUARDED_BY).edge("fn:mw", "fn:session", EdgeType.INVOKES).edge("fn:session", "op:verify", EdgeType.INVOKES)
    assert g.run("route-without-auth") == []


def test_a_guard_that_is_an_authentication_package_counts() -> None:
    g = G()
    route(g, "me", "/api/me")
    g.node("pkg:clerk", NodeType.PACKAGE, capabilities=[{"tag": "auth"}])
    g.edge("h:me", "pkg:clerk", EdgeType.GUARDED_BY)
    assert g.run("route-without-auth") == []


def test_merely_using_a_package_that_can_do_authentication_is_not_an_identity_check() -> None:
    # supabase-js has an auth capability, but a handler that calls it to read a table has checked nobody
    g = G()
    route(g, "chat", "/api/chat")
    g.node("pkg:supabase", NodeType.PACKAGE, capabilities=[{"tag": "db_client"}, {"tag": "auth"}])
    g.edge("h:chat", "pkg:supabase", EdgeType.INVOKES)
    assert [c.subject for c in g.run("route-without-auth")] == ["ep:chat"]


def test_a_route_whose_handler_checks_identity_itself_is_not_a_finding() -> None:
    g = G()
    route(g, "me", "/api/me", ops=("auth_check", "db_write"))
    assert g.run("route-without-auth") == []


def test_middleware_that_does_not_check_identity_is_a_candidate_for_the_judge() -> None:
    g = G()
    route(g, "notes", "/api/notes")
    g.node("fn:logRequest", NodeType.FUNCTION)
    g.edge("h:notes", "fn:logRequest", EdgeType.GUARDED_BY)
    (c,) = g.run("route-without-auth")
    assert c.judge is True and c.confidence == 0.5 and "nothing in it checks who is calling" in c.detail


def test_next_style_middleware_that_reaches_an_identity_check_covers_the_routes() -> None:
    g = G()
    route(g, "chat", "/api/chat")
    g.node("mw", NodeType.MIDDLEWARE).node("fn:middleware", NodeType.FUNCTION).node("op:getUser", NodeType.OPERATION, operation="auth_check")
    g.edge("h:chat", "mw", EdgeType.GUARDED_BY).edge("mw", "fn:middleware", EdgeType.INVOKES).edge("fn:middleware", "op:getUser", EdgeType.INVOKES)
    assert g.run("route-without-auth") == []


@pytest.mark.parametrize("path", ["/health", "/api/v1/ping", "/login", "/api/auth/callback", "/signup", "/docs", "/static/app.js"])
def test_public_looking_routes_are_not_candidates(path: str) -> None:
    g = G()
    route(g, "p", path)
    assert g.run("route-without-auth") == []


def test_the_path_is_shown_as_written_but_matched_in_lower_case() -> None:
    g = G()
    route(g, "a", "action:addNote")
    route(g, "b", "/API/Health")
    (c,) = g.run("route-without-auth")
    assert "POST action:addNote" in c.detail  # the public-path words are matched case-insensitively, /API/Health is dropped


def test_a_route_that_reaches_nothing_risky_is_not_a_candidate() -> None:
    g = G()
    route(g, "static", "/api/version-info", ops=())
    assert g.run("route-without-auth") == []


def test_a_route_with_an_identity_check_beyond_six_calls_is_not_seen() -> None:
    g = G()
    route(g, "deep", "/api/deep")
    prev = "h:deep"
    for i in range(8):
        g.node(f"fn:{i}", NodeType.FUNCTION).edge(prev, f"fn:{i}", EdgeType.INVOKES)
        prev = f"fn:{i}"
    g.node("op:auth", NodeType.OPERATION, operation="auth_check").edge(prev, "op:auth", EdgeType.INVOKES)
    assert len(g.run("route-without-auth")) == 1  # reported rather than assumed safe: the walk is bounded


# --------------------------------------------------------------------------------- table-without-rls


def table(g: G, name: str, rls: bool, kind: str = "table", roles: tuple[str, ...] = ("anon", "authenticated"), invoker: Any = None) -> str:
    tid = f"table:public.{name}"
    g.node(tid, NodeType.TABLE, f"public.{name}", file="m.sql", kind=kind, rls_enabled=rls, api_roles=list(roles), security_invoker=invoker)
    return tid


def use(g: G, tid: str, side: str, write: bool = False, n: int = 1) -> None:
    op = f"op:{tid}:{side}:{write}:{n}"
    g.node(op, NodeType.OPERATION, operation="db_write" if write else "db_read", side=side)
    g.edge(op, tid, EdgeType.WRITES_TO if write else EdgeType.READS_FROM)


def policy(g: G, tid: str, name: str, command: str, always: bool, roles: tuple[str, ...] = ("anon",), using: Any = "unset", functions: tuple[str, ...] = ()) -> str:
    pid = f"policy:{tid}/{name}"
    if using == "unset":
        using = {"always_true": always, "functions": list(functions), "columns": [], "subquery": False}
    g.node(pid, NodeType.POLICY, name, file="m.sql", command=command, roles=list(roles), always_true=always, using=using)
    g.edge(tid, pid, EdgeType.GUARDED_BY)
    return pid


def test_a_table_without_rls_that_the_browser_reads_is_high_and_one_it_writes_is_critical() -> None:
    g = G()
    read, wrote = table(g, "notes", False), table(g, "orders", False)
    use(g, read, "browser")
    use(g, wrote, "both", write=True)
    found = {c.subject: c for c in g.run("table-without-rls")}
    assert found[read].severity.value == "high" and found[wrote].severity.value == "critical"
    assert "switched off" in found[read].detail and "reads it" in found[read].detail and "writes to it" in found[wrote].detail


def test_a_table_only_server_code_uses_is_not_a_candidate() -> None:
    g = G()
    use(g, table(g, "secrets", False), "server")
    assert g.run("table-without-rls") == []


def test_a_table_the_api_roles_cannot_reach_is_not_a_candidate() -> None:
    g = G()
    use(g, table(g, "audit", False, roles=()), "browser")
    assert g.run("table-without-rls") == []


def test_a_table_with_rls_on_and_a_proper_policy_is_not_a_candidate() -> None:
    g = G()
    t = table(g, "profiles", True)
    use(g, t, "browser")
    policy(g, t, "own", "select", False, roles=("authenticated",), functions=("auth.uid",))
    assert g.run("table-without-rls") == []


def test_an_always_true_policy_for_the_command_the_browser_uses_is_a_finding() -> None:
    g = G()
    t = table(g, "messages", True)
    use(g, t, "browser", write=True)
    pid = policy(g, t, "open insert", "insert", True)
    (c,) = g.run("table-without-rls")
    assert c.subject == t and c.related == (pid,) and "always true" in c.detail and c.severity.value == "high" and c.judge is False


def test_an_always_true_policy_for_a_command_the_browser_does_not_use_is_not() -> None:
    g = G()
    t = table(g, "messages", True)
    use(g, t, "browser")  # only reads
    policy(g, t, "open insert", "insert", True)
    assert g.run("table-without-rls") == []


def test_a_view_without_security_invoker_bypasses_rls() -> None:
    g = G()
    bypass, safe = table(g, "note_titles", False, kind="view", invoker=False), table(g, "safe_notes", False, kind="view", invoker=True)
    use(g, bypass, "browser")
    use(g, safe, "browser")
    assert [c.subject for c in g.run("table-without-rls")] == [bypass]


def test_a_policy_that_never_mentions_the_caller_goes_to_the_judge() -> None:
    g = G()
    t = table(g, "docs", True)
    use(g, t, "browser")
    policy(g, t, "published", "select", False, roles=("public",), functions=())
    (c,) = g.run("table-without-rls")
    assert c.judge is True and c.severity.value == "medium" and "does not refer to the signed-in user" in c.detail


def test_a_policy_with_no_using_clause_is_not_judged_as_unbound() -> None:
    g = G()
    t = table(g, "docs", True)
    use(g, t, "browser", write=True)
    policy(g, t, "ins", "insert", False, roles=("authenticated",), using=None)
    assert g.run("table-without-rls") == []


# --------------------------------------------------------------- untrusted-input-to-memory-or-tool


def flow(g: G, source: str, sink: str, op: str, kind: str, trust: str) -> None:
    if g.store.get_node(source) is None:
        g.node(source, NodeType.SOURCE, kind=kind, trust=trust)
    if g.store.get_node(sink) is None:
        g.node(sink, NodeType.OPERATION, operation=op)
    g.edge(source, sink, EdgeType.PASSES_UNTRUSTED_TO, sink_operation=op, kind=kind, trust=trust)


def test_request_input_written_to_a_memory_store_is_a_finding() -> None:
    g = G()
    flow(g, "src:body", "op:save", "db_write", "request", "attacker")
    g.node("memory:notes", NodeType.MEMORY, "notes").edge("op:save", "memory:notes", EdgeType.PERSISTS_TO)
    (c,) = g.run("untrusted-input-to-memory-or-tool")
    assert c.subject == "op:save" and set(c.related) == {"src:body", "memory:notes"} and c.severity.value == "high" and "read back into a prompt" in c.detail


def test_a_model_chosen_tool_argument_written_to_memory_is_medium() -> None:
    g = G()
    flow(g, "src:text", "op:save", "db_write", "tool_input", "model")
    g.node("memory:notes", NodeType.MEMORY, "notes").edge("op:save", "memory:notes", EdgeType.PERSISTS_TO)
    (c,) = g.run("untrusted-input-to-memory-or-tool")
    assert c.severity.value == "medium" and c.confidence == 0.6


def test_the_models_own_output_saved_as_history_is_not_a_finding() -> None:
    g = G()
    flow(g, "src:out", "op:save", "db_write", "model_output", "model")
    g.node("memory:messages", NodeType.MEMORY, "messages").edge("op:save", "memory:messages", EdgeType.PERSISTS_TO)
    assert g.run("untrusted-input-to-memory-or-tool") == []


def test_a_write_to_a_store_nothing_reads_back_is_not_memory_poisoning() -> None:
    g = G()
    flow(g, "src:body", "op:save", "db_write", "request", "attacker")
    assert g.run("untrusted-input-to-memory-or-tool") == []


def tool(g: G, name: str, op: str, gate: bool = False, approved: bool = False) -> str:
    t, src = f"fn:{name}#tool", f"fn:{name}#source:arg"
    g.node(t, NodeType.TOOL, name)
    g.node(src, NodeType.SOURCE, kind="tool_input", trust="model")
    g.edge(t, src, EdgeType.PASSES_UNTRUSTED_TO, role="input")
    flow(g, src, f"op:{name}", op, "tool_input", "model")
    if gate:
        g.node(f"gate:{name}", NodeType.APPROVAL_GATE).edge(t, f"gate:{name}", EdgeType.GUARDED_BY)
    if approved:
        g.node(f"approval:{name}", NodeType.APPROVAL_GATE).edge(f"approval:{name}", t, EdgeType.APPROVES)
    return t


def test_a_tool_that_hands_model_chosen_arguments_to_a_shell_is_critical_and_needs_no_judge() -> None:
    g = G()
    t = tool(g, "run", "shell")
    (c,) = g.run("untrusted-input-to-memory-or-tool")
    assert c.subject == t and c.severity.value == "critical" and c.judge is False and "shell" in c.detail


def test_a_file_write_tool_goes_to_the_judge_because_the_path_may_be_fixed() -> None:
    g = G()
    tool(g, "save", "file_write")
    (c,) = g.run("untrusted-input-to-memory-or-tool")
    assert c.severity.value == "high" and c.judge is True and c.confidence == 0.5


@pytest.mark.parametrize("kwargs", [{"gate": True}, {"approved": True}])
def test_a_tool_with_an_approval_step_is_not_a_finding(kwargs: dict[str, bool]) -> None:
    g = G()
    tool(g, "run", "shell", **kwargs)
    assert g.run("untrusted-input-to-memory-or-tool") == []


def test_a_tool_whose_dangerous_call_gets_nothing_the_model_chose_is_not_a_finding() -> None:
    g = G()
    g.node("fn:t#tool", NodeType.TOOL, "t").node("op:run", NodeType.OPERATION, operation="shell")
    assert g.run("untrusted-input-to-memory-or-tool") == []
