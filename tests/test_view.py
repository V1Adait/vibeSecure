"""The security view: what is kept, what is folded into 'reaches' edges, what is grouped, and that it is stable."""

from typing import Any

from tests.test_l2_checks import G
from vibesecure.graph.view import SecurityView, build_security_view, load_rules
from vibesecure.schema.evidence import Evidence, ResolvedBy, SyntaxSpan
from vibesecure.schema.finding import FixType, Layer, Severity, Finding, stable_finding_id
from vibesecure.schema.graph import EdgeType, Node, NodeType


def finding(g: G, node_ids: list[str], check: str = "route-without-auth", severity: Severity = Severity.HIGH, layer: Layer = Layer.L2) -> Finding:
    ev = Evidence(file="a.ts", start_line=1, end_line=1, span=SyntaxSpan(node_type="x", start_byte=0, end_byte=1), extraction_method="t")
    f = Finding(id=stable_finding_id(check, "a.ts", node_ids), check_id=check, layer=layer, severity=severity, confidence=0.8, title=f"title of {check}",
                message="m", source_tool="t", evidence=ev, node_ids=node_ids, fix_type=FixType.GUIDANCE)  # fmt: skip
    g.store.upsert_finding(f)
    g.store.attach_finding(node_ids[0], f.id)
    return f


def view(g: G) -> SecurityView:
    return build_security_view(g.store)


def ids(v: SecurityView) -> set[str]:
    return {n.id for n in v.nodes}


_NEXT_BYTE = [1000]


def op(g: G, node_id: str, operation: str, caller: str = "fn:a", package: str = "npm:x", start: int | None = None, **attrs: Any) -> None:
    """A labelled call site made by `caller`. Calls start at different bytes unless a test says they share one."""
    if start is None:
        _NEXT_BYTE[0] += 100
        start = _NEXT_BYTE[0]
    ev = Evidence(file="a.ts", start_line=1, end_line=1, span=SyntaxSpan(node_type="call", start_byte=start, end_byte=start + 5), extraction_method="t")
    g.store.upsert_node(Node(id=node_id, type=NodeType.OPERATION, name=operation, evidence=ev, confidence=1.0, resolved_by=ResolvedBy.STATIC,
                             attrs={"operation": operation, "package": package, "symbol": operation, **attrs}))  # fmt: skip
    g.edge(caller, node_id, EdgeType.INVOKES)


# -------------------------------------------------------------------------------- what is kept


def test_plain_code_is_left_out_and_folded_into_a_reaches_edge() -> None:
    g = G()
    g.node("ep", NodeType.ENDPOINT, "POST /a", method="POST", full_path="/a").node("h", NodeType.HANDLER).node("fn:one", NodeType.FUNCTION, "one").node("fn:two", NodeType.FUNCTION, "two")
    g.edge("ep", "h", EdgeType.INVOKES).edge("h", "fn:one", EdgeType.INVOKES).edge("fn:one", "fn:two", EdgeType.INVOKES)
    op(g, "op:w", "db_write", caller="fn:two")
    g.node("mod", NodeType.MODULE, "a.ts").node("cls", NodeType.CLASS, "C").edge("mod", "fn:one", EdgeType.IMPORTS)
    v = view(g)
    assert ids(v) == {"ep", "op:w"}  # no functions, modules or classes
    (e,) = v.edges
    assert (e.source, e.target, e.type, e.hops, e.via) == ("ep", "op:w", "reaches", 3, ["h", "one", "two"])


def test_a_handler_is_shown_as_its_route() -> None:
    g = G()
    g.node("ep", NodeType.ENDPOINT, "GET /a", method="GET", full_path="/a").node("h", NodeType.HANDLER)
    g.node("src", NodeType.SOURCE, "h req", kind="request", trust="attacker").edge("h", "src", EdgeType.PASSES_UNTRUSTED_TO, role="input").edge("ep", "h", EdgeType.INVOKES)
    op(g, "op:w", "shell")
    g.edge("src", "op:w", EdgeType.PASSES_UNTRUSTED_TO, sink_operation="shell")
    v = view(g)
    assert {(e.source, e.target, e.type) for e in v.edges} >= {("ep", "src", "passes_untrusted_to"), ("src", "op:w", "passes_untrusted_to")}


def test_low_risk_operations_and_import_edges_are_not_shown() -> None:
    g = G()
    g.node("ep", NodeType.ENDPOINT, "GET /a", full_path="/a").node("h", NodeType.HANDLER).edge("ep", "h", EdgeType.INVOKES)
    for name in ("log", "none", "file_read", "prompt_build", "model_config"):
        op(g, f"op:{name}", name, caller="h")
    op(g, "op:s", "shell", caller="h")
    g.node("pkg", NodeType.PACKAGE, "x").edge("op:s", "pkg", EdgeType.INVOKES)
    assert ids(view(g)) == {"ep", "op:s"}


def test_credentials_are_shown_only_when_they_are_secrets() -> None:
    g = G()
    g.node("env:SECRET_KEY", NodeType.CREDENTIAL, "SECRET_KEY", kind="env_var", secret_like=True)
    g.node("env:API_URL", NodeType.CREDENTIAL, "API_URL", kind="env_var", secret_like=False, exposed_to_browser=True)
    g.node("k8s-secret:p/db", NodeType.CREDENTIAL, "db", kind="k8s_secret", values_committed=True)
    assert ids(view(g)) == {"env:SECRET_KEY", "k8s-secret:p/db"}


def test_policies_appear_only_when_they_matter_and_always_true_ones_do() -> None:
    g = G()
    g.node("table:t", NodeType.TABLE, "public.t", kind="table", rls_enabled=True, schema="public")
    g.node("policy:ok", NodeType.POLICY, "ok", always_true=False).node("policy:open", NodeType.POLICY, "open", always_true=True, table="public.t")
    assert ids(view(g)) == {"table:t", "policy:open"}


def test_a_package_is_shown_only_with_a_vulnerability() -> None:
    g = G()
    g.node("pkg:a", NodeType.PACKAGE, "a").node("pkg:b", NodeType.PACKAGE, "b")
    finding(g, ["pkg:b"], check="osv", layer=Layer.L0)
    v = view(g)
    assert ids(v) == {"pkg:b"} and v.nodes[0].kind == "dependency" and v.nodes[0].worst == Severity.HIGH


# ------------------------------------------------------------------------------------- grouping


def test_many_similar_calls_become_one_group_with_a_count_and_a_sample() -> None:
    g = G()
    g.node("ep", NodeType.ENDPOINT, "GET /a", full_path="/a").node("h", NodeType.HANDLER).edge("ep", "h", EdgeType.INVOKES)
    for i in range(30):
        g.node(f"fn:{i}", NodeType.FUNCTION, f"f{i}").edge("h", f"fn:{i}", EdgeType.INVOKES)
        op(g, f"op:{i:02d}", "file_write", caller=f"fn:{i}", package="stdlib:node")
    v = view(g)
    (group,) = [n for n in v.nodes if n.members > 1]
    assert group.id == "group:op:file_write:stdlib:node" and group.members == 30 and group.label == "file_write via Node.js built-ins (30)"
    assert group.sample == [f"op:{i:02d}" for i in range(5)] and len(v.nodes) == 2
    (e,) = v.edges
    assert (e.source, e.target, e.count) == ("ep", group.id, 30)  # thirty reaches edges are one


def test_a_node_on_a_finding_path_is_never_grouped() -> None:
    g = G()
    g.node("ep", NodeType.ENDPOINT, "GET /a", full_path="/a").node("h", NodeType.HANDLER).edge("ep", "h", EdgeType.INVOKES)
    for i in range(30):
        op(g, f"op:{i:02d}", "file_write", caller="h", package="stdlib:node")
    finding(g, ["ep", "op:07"])
    v = view(g)
    assert "op:07" in ids(v) and any(n.members == 29 for n in v.nodes)
    assert v.paths[0].nodes == ["ep", "op:07"]


def test_a_risky_call_nothing_reaches_is_summarised_per_operation() -> None:
    g = G()
    op(g, "op:a", "shell", caller="fn:lonely", package="stdlib:python")
    op(g, "op:b", "shell", caller="fn:other", package="npm:x")
    g.node("ep", NodeType.ENDPOINT, "GET /a", full_path="/a").node("h", NodeType.HANDLER).edge("ep", "h", EdgeType.INVOKES)
    op(g, "op:c", "db_write", caller="h")
    v = view(g)
    elsewhere = [n for n in v.nodes if n.id.startswith("group:elsewhere")]
    assert len(elsewhere) == 1 and elsewhere[0].members == 2 and "elsewhere, not reached" in elsewhere[0].label and "op:c" in ids(v)


def test_calls_chained_in_one_expression_are_one_node_showing_the_strongest_operation() -> None:
    g = G()
    g.node("ep", NodeType.ENDPOINT, "GET /a", full_path="/a").node("h", NodeType.HANDLER).edge("ep", "h", EdgeType.INVOKES)
    op(g, "op:from", "db_read", caller="h", start=100)
    op(g, "op:insert", "db_write", caller="h", start=100)  # db.from().insert(): both start at the receiver
    op(g, "op:other", "db_read", caller="h", start=500)
    v = view(g)
    assert ids(v) == {"ep", "op:insert", "op:other"}


def test_findings_of_a_merged_call_belong_to_the_node_shown() -> None:
    g = G()
    g.node("ep", NodeType.ENDPOINT, "GET /a", full_path="/a").node("h", NodeType.HANDLER).edge("ep", "h", EdgeType.INVOKES)
    op(g, "op:from", "db_read", caller="h", start=100)
    op(g, "op:insert", "db_write", caller="h", start=100)
    finding(g, ["op:from"], check="opengrep.sqli", layer=Layer.L0, severity=Severity.CRITICAL)
    node = view(g).node("op:insert")
    assert node is not None and node.worst == Severity.CRITICAL and node.finding_counts == {"critical": 1}


def test_the_same_call_made_twice_in_one_function_is_one_node() -> None:
    g = G()
    g.node("ep", NodeType.ENDPOINT, "GET /a", full_path="/a").node("h", NodeType.HANDLER).edge("ep", "h", EdgeType.INVOKES)
    op(g, "op:env#1", "secret_read", caller="h")
    op(g, "op:env#2", "secret_read", caller="h")
    assert len([n for n in view(g).nodes if n.type == "Operation"]) == 1


def test_a_big_graph_is_grouped_until_it_fits() -> None:
    g = G()
    for i in range(400):
        g.node(f"ep:{i}", NodeType.ENDPOINT, f"GET /r{i}/{i}", full_path=f"/r{i}/{i}", method="GET")
    v = view(g)
    assert len(v.nodes) <= load_rules().max_nodes and sum(n.members for n in v.nodes) == 400


# ------------------------------------------------------------------------------------- findings


def test_findings_sit_on_their_node_worst_first_and_counted_by_severity() -> None:
    g = G()
    g.node("table:t", NodeType.TABLE, "public.t", kind="table", rls_enabled=False, schema="public", api_roles=["anon"])
    finding(g, ["table:t"], check="table-without-rls", severity=Severity.HIGH)
    finding(g, ["table:t"], check="trivy.misconfig", severity=Severity.CRITICAL, layer=Layer.L0)
    node = view(g).node("table:t")
    assert node is not None and node.worst == Severity.CRITICAL and node.finding_counts == {"critical": 1, "high": 1}
    assert [f.check_id for f in node.findings] == ["trivy.misconfig", "table-without-rls"]
    assert node.attrs["rls_enabled"] is False and node.attrs["policy_count"] == 0


def test_a_check_finding_has_a_path_through_the_nodes_it_names() -> None:
    g = G()
    g.node("ep", NodeType.ENDPOINT, "GET /a", full_path="/a").node("h", NodeType.HANDLER).edge("ep", "h", EdgeType.INVOKES)
    f = finding(g, ["ep", "h"])
    (p,) = view(g).paths
    assert p.finding_id == f.id and p.nodes == ["ep"]  # the handler is shown as its route


# ----------------------------------------------------------------------------------- stability


def test_the_same_graph_gives_the_same_view() -> None:
    def build() -> str:
        g = G()
        g.node("ep", NodeType.ENDPOINT, "GET /a", full_path="/a").node("h", NodeType.HANDLER).edge("ep", "h", EdgeType.INVOKES)
        for i in range(12):
            op(g, f"op:{i}", "http_request", caller="h", package="npm:z")
        finding(g, ["ep", "op:3"])
        return view(g).model_dump_json()

    assert build() == build()


def test_the_view_says_how_much_was_left_out() -> None:
    g = G()
    for i in range(5):
        g.node(f"fn:{i}", NodeType.FUNCTION)
    v = view(g)
    assert (v.graph_nodes, v.graph_edges) == (5, 0) and "5 nodes and 0 edges in graph.db; this view shows 0 nodes" in v.notes[0]
