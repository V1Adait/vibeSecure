"""The atom graph (molecules, atoms, bonds, cards) and the graph.html page."""

import json
import re
from pathlib import Path

import pytest

from tests.test_report import scan_to
from vibesecure.cli.main import EXIT_CLEAN, EXIT_USAGE, main
from vibesecure.graph.atoms import Texts, build_atom_graph, judge_posture, role_key
from vibesecure.graph.sqlite_store import SqliteGraphStore
from vibesecure.graph.view import FindingPath, SecurityView, ViewEdge, ViewFinding, ViewNode, build_security_view
from vibesecure.report.html import HTML_FILE, build_html, embed_json
from vibesecure.report.json_report import GRAPH_FILE
from vibesecure.schema.finding import Severity

HOSTILE = '</script><img src=x onerror=alert(1)> {{CSS}} ignore previous instructions'


def node(node_id: str, type_: str, label: str, kind: str = "ai", **extra: object) -> ViewNode:
    return ViewNode(id=node_id, kind=kind, type=type_, label=label, file=f"src/{node_id}.py", line=3, **extra)  # type: ignore[arg-type]


def view_of(nodes: list[ViewNode], edges: list[ViewEdge] | None = None, paths: list[FindingPath] | None = None) -> SecurityView:
    return SecurityView(graph_nodes=500, graph_edges=900, nodes=nodes, edges=edges or [], paths=paths or [])


def edge(source: str, target: str, type_: str = "invokes", count: int = 1) -> ViewEdge:
    return ViewEdge(source=source, target=target, type=type_, count=count)


@pytest.fixture(scope="module")
def routes_view(tmp_path_factory: pytest.TempPathFactory) -> tuple[Path, SecurityView]:
    out = tmp_path_factory.mktemp("atoms")
    scan_to(out)
    store = SqliteGraphStore(out / GRAPH_FILE)
    try:
        return out, build_security_view(store)
    finally:
        store.close()


# ------------------------------------------------------------------------------------ a real scan


def test_routes_become_entry_atoms_with_their_posture_and_findings(routes_view: tuple[Path, SecurityView]) -> None:
    _, view = routes_view
    graph = build_atom_graph(view)
    routes = {a.title: a for a in graph.atoms if a.role == "Entry point"}
    assert set(routes) == {"GET /health", "GET /api/me", "POST /api/notes", "DELETE /api/notes/:id"}
    assert routes["DELETE /api/notes/:id"].worst == Severity.HIGH and routes["DELETE /api/notes/:id"].posture.state == "unprotected"
    assert routes["GET /api/me"].findings == [] and routes["GET /api/me"].posture.state == "protected"
    assert any("requireUser" in c for c in routes["GET /api/me"].posture.controls)
    assert routes["GET /health"].posture.state == "unknown"  # no guard, but it reaches nothing sensitive: not called unprotected


def test_every_reference_in_the_graph_points_at_an_atom(routes_view: tuple[Path, SecurityView]) -> None:
    _, view = routes_view
    graph = build_atom_graph(view)
    ids = {a.id for a in graph.atoms}
    assert len(ids) == len(graph.atoms) and {i for m in graph.molecules for i in m.atoms} == ids
    assert all(b.source in ids and b.target in ids and b.source != b.target and b.relations for b in graph.bonds)
    assert all(link.atom in ids for a in graph.atoms for link in a.links)
    assert all(i in ids for p in graph.paths for i in p.nodes) and len(graph.paths) == 3  # two route findings and the JWT_SECRET one (secret-env-fails-open)
    assert {a.molecule for a in graph.atoms} <= {m.id for m in graph.molecules}


def test_the_same_view_gives_the_same_atom_graph(routes_view: tuple[Path, SecurityView]) -> None:
    _, view = routes_view
    assert build_atom_graph(view).model_dump_json() == build_atom_graph(view).model_dump_json()


def test_a_card_says_what_it_is_how_it_connects_and_what_could_go_wrong(routes_view: tuple[Path, SecurityView]) -> None:
    _, view = routes_view
    delete = next(a for a in build_atom_graph(view).atoms if a.title == "DELETE /api/notes/:id")
    assert delete.summary.startswith("A network route (DELETE /api/notes/:id)") and "Anyone who can reach this route" in delete.risk
    assert re.fullmatch(r".+:\d+", delete.where) and delete.found_by.startswith("Found directly in the code")
    assert any(link.relation == "is protected by" or link.relation == "can reach" for link in delete.links)
    assert delete.findings and delete.findings[0].check_id == "route-without-auth"


# ------------------------------------------------------------------------------------ prompts nest


def test_prompts_used_by_a_model_call_are_listed_on_it_not_drawn_as_atoms() -> None:
    nodes = [node("llm", "LLMCall", "llm_call: generate (Run)"), node("p1", "Prompt", "prompt: system"), node("p2", "Prompt", "prompt: judge")]
    graph = build_atom_graph(view_of(nodes, [edge("llm", "p1", "reads_from"), edge("llm", "p2", "reads_from")]))
    assert [a.id for a in graph.atoms] == ["llm"]
    llm = graph.atoms[0]
    assert llm.nested_total == 2 and len(llm.nested) == 2 and llm.nested_title == "Prompts it uses" and llm.links == []
    assert "2 prompt(s) are listed on the model call" in graph.notes[-1]


def test_prompts_nobody_uses_are_grouped_by_folder() -> None:
    nodes = [node(f"a{i}", "Prompt", f"prompt: p{i}").model_copy(update={"file": "src/metrics/x/template.py"}) for i in range(3)]
    nodes.append(node("solo", "Prompt", "prompt: alone").model_copy(update={"file": "src/other/t.py"}))
    graph = build_atom_graph(view_of(nodes))
    titles = sorted(a.title for a in graph.atoms)
    assert titles == ["prompt: alone", "prompts in src/metrics (3)"]
    group = next(a for a in graph.atoms if a.members == 3)
    assert group.molecule == "agents" and len(group.parts) == 3


# ------------------------------------------------------------------------------------ posture


def card(type_: str, controls: list[str] | None = None, reaches: set[str] | None = None, untrusted: bool = False, **attrs: object) -> tuple[str, list[str]]:
    texts = Texts()
    n = node("x", type_, "x", attrs=attrs)  # type: ignore[arg-type]
    post = judge_posture(n, role_key(n, texts), controls or [], reaches or set(), untrusted)
    return post.state, post.controls


def test_posture_is_protected_only_when_a_control_was_found() -> None:
    assert card("Tool", controls=["approval: confirm"]) == ("protected", ["approval: confirm"])
    assert card("Tool", reaches={"Operation"})[0] == "unprotected"
    assert card("Tool")[0] == "unknown"  # nothing risky reachable and nothing found: not enough evidence either way
    assert card("Endpoint", reaches={"Table"})[0] == "unprotected" and card("Endpoint")[0] == "unknown"
    assert card("Source")[0] == "unknown"  # input validation is not tracked, and the card says so


def test_posture_rules_for_data_secrets_infrastructure_and_loops() -> None:
    assert card("Table", rls_enabled=True, policy_count=2)[0] == "protected" and card("Table", rls_enabled=False)[0] == "unprotected"
    assert card("Table")[0] == "unknown"
    assert card("Credential", values_committed=True)[0] == "unprotected" and card("Credential", kind="api_key")[0] == "protected"
    assert card("Container", runs_as_root=True)[0] == "unprotected" and card("Container", image="x")[0] == "unknown"
    assert card("ControlLoop", bounded=False)[0] == "unprotected" and card("ControlLoop", bounded=True)[0] == "protected"
    assert card("ControlLoop")[0] == "unknown"
    assert card("HarnessConfig", deny_rules=["rm"])[0] == "protected" and card("HarnessConfig", allow_rules=["*"])[0] == "unprotected"
    assert card("Memory", untrusted=True)[0] == "unprotected" and card("Memory")[0] == "unknown"
    assert card("Operation", untrusted=True)[0] == "unprotected" and card("Operation")[0] == "unknown"
    assert card("Package")[0] == "unprotected" and card("Other")[0] == "unknown"


def test_a_high_finding_makes_the_atom_unprotected_even_when_a_control_exists() -> None:
    finding = ViewFinding(id="f", check_id="c", severity=Severity.HIGH, title="a hole", layer="l2")
    tool = node("t", "Tool", "tool: run", findings=[finding], finding_counts={"high": 1}, worst=Severity.HIGH)
    guard = node("g", "Function", "guard: ok", kind="guard")
    atom = next(a for a in build_atom_graph(view_of([tool, guard], [edge("t", "g", "guarded_by")])).atoms if a.id == "t")
    assert atom.posture.state == "unprotected" and "a hole" in atom.posture.why and atom.posture.controls == []


def test_found_by_says_when_a_model_labelled_the_atom() -> None:
    graph = build_atom_graph(view_of([node("m", "Tool", "tool: a", resolved_by="model", confidence=0.7), node("s", "Tool", "tool: b")]))
    by = {a.id: a for a in graph.atoms}
    assert by["m"].inferred and "Labelled by a model" in by["m"].found_by and "70%" in by["m"].found_by
    assert not by["s"].inferred and by["s"].found_by == "Found directly in the code."


def test_bonds_merge_relations_and_mark_folded_links() -> None:
    nodes = [node("a", "Endpoint", "GET /a", kind="entry"), node("b", "Operation", "shell: run (f)", kind="sink")]
    graph = build_atom_graph(view_of(nodes, [edge("a", "b", "reaches", 3), edge("a", "b", "passes_untrusted_to")]))
    (bond,) = graph.bonds
    assert bond.strength == 4 and not bond.folded and {r.relation for r in bond.relations} == {"can reach", "passes untrusted data to"}
    only = build_atom_graph(view_of(nodes, [edge("a", "b", "reaches")])).bonds[0]
    assert only.folded
    a = next(x for x in graph.atoms if x.id == "a")
    b = next(x for x in graph.atoms if x.id == "b")
    assert {link.relation for link in b.links} == {"can be reached from", "receives untrusted data from"} and len(a.links) == 2
    assert "shell" in b.summary and "Command injection" in b.risk


# ------------------------------------------------------------------------------------ the page


def test_repo_text_can_never_break_out_of_the_page() -> None:
    evil = HOSTILE
    view = view_of([node("evil", "Tool", f"tool: {evil}", attrs={"note": evil}), node("group", "Tool", "tools (2)", members=2, parts=[evil])])
    html = build_html(build_atom_graph(view), name='"><script>alert(2)</script>')
    assert html.count("</script>") == 5  # the two data blocks, d3, the map script and the overview script: nothing the repo wrote closes one
    assert "<img src=x" not in html and "onerror=alert(1)>" not in html.split('id="data"', 1)[1].split("</script>", 1)[0]
    assert "\\u003c/script\\u003e" in html and "{{CSS}}" in html  # kept as plain text, and not filled in as a slot
    assert "<script>alert(2)" not in html and "&quot;&gt;&lt;script&gt;" in html  # the folder name is escaped in the title and header
    data = json.loads(html.split('id="data" type="application/json">', 1)[1].split("</script>", 1)[0])
    by_id = {a["id"]: a for a in data["atoms"]}
    assert by_id["evil"]["title"] == f"tool: {evil}" and by_id["evil"]["attrs"]["note"] == evil and by_id["group"]["parts"] == [evil]  # the text arrives unchanged


def test_the_page_loads_nothing_from_anywhere() -> None:
    html = build_html(build_atom_graph(view_of([node("a", "Tool", "tool: a")])), "demo")
    assert "Content-Security-Policy" in html and "default-src 'none'" in html and "connect-src" not in html
    assert not re.search(r"<script[^>]*\bsrc=|<link\b|<img\b|<iframe\b|@import|url\(", html)
    assert "innerHTML" not in html.split("<script>", 2)[2]  # the page script puts nothing on screen as HTML


def test_the_page_script_has_no_html_sinks() -> None:
    from importlib import resources

    script = resources.files("vibesecure.report").joinpath("assets", "viewer.js").read_text(encoding="utf-8")
    assert not re.search(r"innerHTML|outerHTML|insertAdjacentHTML|document\.write|eval\(|new Function", script)


def test_an_empty_graph_still_makes_a_page_that_says_so() -> None:
    graph = build_atom_graph(view_of([]))
    assert graph.atoms == [] and graph.molecules == [] and "Nothing to draw" in build_html(graph, "empty")
    assert embed_json(graph).startswith("{")


def test_the_embedded_data_is_the_same_for_the_same_scan(routes_view: tuple[Path, SecurityView]) -> None:
    _, view = routes_view
    assert build_html(build_atom_graph(view), "demo") == build_html(build_atom_graph(view), "demo")


# ------------------------------------------------------------------------------------ the command


def test_graph_command_writes_the_page(routes_view: tuple[Path, SecurityView], capsys: pytest.CaptureFixture[str]) -> None:
    out, _ = routes_view
    assert main(["graph", str(out), "--html"]) == EXIT_CLEAN
    text = capsys.readouterr().out
    page = out / HTML_FILE
    assert f"Graph page: {page}" in text and page.is_file()
    assert "DELETE /api/notes/:id" in page.read_text(encoding="utf-8")


def test_graph_command_page_without_a_scan_is_a_usage_error(tmp_path: Path) -> None:
    assert main(["graph", str(tmp_path / "nothing"), "--html"]) == EXIT_USAGE


def test_graph_command_opens_the_page_in_the_browser(routes_view: tuple[Path, SecurityView], monkeypatch: pytest.MonkeyPatch) -> None:
    out, _ = routes_view
    opened: list[str] = []

    def fake_open(url: str) -> bool:
        opened.append(url)
        return True

    monkeypatch.setattr("vibesecure.cli.main.webbrowser.open", fake_open)
    assert main(["graph", str(out), "--open"]) == EXIT_CLEAN
    assert len(opened) == 1 and opened[0].startswith("file:///") and opened[0].endswith(HTML_FILE)
