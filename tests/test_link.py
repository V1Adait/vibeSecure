from pathlib import Path
from typing import Any

from tests.test_classify import APP, BASE
from tests.test_inventory import make_repo
from vibesecure.graph.sqlite_store import SqliteGraphStore
from vibesecure.graph.traversal import reachable_from, to_networkx
from vibesecure.l0.coverage import build_coverage, list_files
from vibesecure.l0.types import ToolRun, ToolStatus
from vibesecure.l1.link import module_id, package_id
from vibesecure.l1.answers import AnswerStore
from vibesecure.l1.pipeline import run_l1
from vibesecure.schema.evidence import Evidence, SyntaxSpan
from vibesecure.schema.finding import FixType, Layer, Severity, stable_finding_id, Finding
from vibesecure.schema.graph import EdgeType, NodeType


def finding(file: str, check: str, **attrs: Any) -> Finding:
    ev = Evidence(file=file, start_line=3, end_line=3, span=SyntaxSpan(node_type="x", start_byte=0, end_byte=1), extraction_method="t")
    return Finding(
        id=stable_finding_id(check, file, [check]), check_id=check, layer=Layer.L0, severity=Severity.HIGH,
        confidence=0.8, title=check, message=check, source_tool="opengrep", evidence=ev, node_ids=[check],
        fix_type=FixType.GUIDANCE, attrs=attrs,
    )  # fmt: skip


def classified_by_agent() -> AnswerStore:
    """The coding agent's answer: anthropic is an LLM client, quoting the code that uses it."""
    answers = AnswerStore()
    answers.submit("classify:pypi:anthropic", "classify_package",
                   {"summary": "x", "capabilities": [{"tag": "llm_client", "proposed_tag": "", "why": "x", "quote": "anthropic.Anthropic()"}], "confidence": 0.9})  # fmt: skip
    return answers


def build(tmp_path: Path, files: dict[str, str], findings: list[Finding] | None = None) -> SqliteGraphStore:
    root = make_repo(tmp_path / "repo", files)
    store = SqliteGraphStore()
    file_list = list_files(root)
    from vibesecure.l0.scan import L0Result

    coverage = build_coverage(file_list, [ToolRun(tool="opengrep", status=ToolStatus.OK, scanned_files=["app.py"])])
    l0 = L0Result(findings=findings or [], runs=[], coverage=coverage)
    run_l1(root, file_list, store, None, l0=l0, fetch=None, work_dir=tmp_path / "work", answers=classified_by_agent())
    return store


def test_the_graph_has_modules_packages_and_usage_edges(tmp_path: Path) -> None:
    store = build(tmp_path, BASE)
    pkg = store.get_node(package_id("pypi", "anthropic"))
    assert pkg is not None and pkg.type == NodeType.PACKAGE
    assert pkg.attrs["state"] == "used" and pkg.attrs["classification"] == "classified"
    caps = pkg.attrs["capabilities"]
    assert isinstance(caps, list) and isinstance(caps[0], dict)
    assert caps[0]["tag"] == "llm_client" and caps[0]["code_backed"] is True
    assert store.get_node(module_id("app.py")).type == NodeType.MODULE  # type: ignore[union-attr]
    imports = [e for e in store.edges(EdgeType.IMPORTS) if e.target == package_id("pypi", "anthropic")]
    assert len(imports) == 1 and imports[0].source == module_id("app.py") and imports[0].evidence.start_line == 1
    ask = store.get_node("app.py::ask")
    assert ask is not None and ask.type == NodeType.FUNCTION
    invokes = [e for e in store.edges(EdgeType.INVOKES) if e.source == "app.py::ask"]
    assert invokes and invokes[0].target == package_id("pypi", "anthropic")
    assert "client.messages.create" in invokes[0].attrs["chains"]  # type: ignore[operator]


def test_function_reaches_the_package_through_the_graph(tmp_path: Path) -> None:
    store = build(tmp_path, BASE)
    graph = to_networkx(store)
    assert package_id("pypi", "anthropic") in reachable_from(graph, ["app.py::ask"], [EdgeType.INVOKES])


def test_findings_attach_to_their_package_or_module(tmp_path: Path) -> None:
    dep = finding("uv.lock", "osv.vulnerable-dependency", package="Anthropic", ecosystem="PyPI")
    code = finding("app.py", "vibesecure.py.sql-injection")
    orphan = finding("docs/nowhere.md", "x")
    store = build(tmp_path, BASE, [dep, code, orphan])
    assert store.findings_for_node(package_id("pypi", "anthropic")) == [dep.id]
    assert store.findings_for_node(module_id("app.py")) == [code.id]
    assert store.get_finding(orphan.id) is not None  # kept even though it has no node


def test_coverage_gaps_become_unscanned_reasons_on_modules(tmp_path: Path) -> None:
    store = build(tmp_path, {**BASE, "other.py": "import json\nimport anthropic\nanthropic.x()\n"})
    assert store.get_node(module_id("app.py")).unscanned_reason is None  # type: ignore[union-attr]
    other = store.get_node(module_id("other.py"))
    assert other is not None and other.unscanned_reason and "not analysed by opengrep" in other.unscanned_reason


def test_the_graph_survives_a_rerun_without_duplicates(tmp_path: Path) -> None:
    store = build(tmp_path, BASE)
    first = (len(list(store.nodes())), len(list(store.edges())))
    root = tmp_path / "repo"
    run_l1(root, list_files(root), store, None, fetch=None, work_dir=tmp_path / "work", answers=classified_by_agent())
    assert (len(list(store.nodes())), len(list(store.edges()))) == first


def test_without_answers_the_map_is_built_and_says_what_it_could_not_classify(tmp_path: Path) -> None:
    root = make_repo(tmp_path / "repo", BASE)
    store = SqliteGraphStore()
    result = run_l1(root, list_files(root), store, None, fetch=None, work_dir=tmp_path / "work")
    pkg = store.get_node(package_id("pypi", "anthropic"))
    assert pkg is not None and pkg.attrs["classification"] == "unclassified" and pkg.attrs["state"] == "used"
    assert result.mapped == (0, 1) and result.ai_components() == []
    assert APP  # fixture sanity
