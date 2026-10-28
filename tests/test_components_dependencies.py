"""Components (P1) and dependency facts (P2): recorded Trivy output on fixtures/dependency-tree."""

import json
from pathlib import Path

from vibesecure.graph.sqlite_store import SqliteGraphStore
from vibesecure.l0.common import build_finding
from vibesecure.l0.coverage import build_coverage, list_files
from vibesecure.l0.dependencies import parse_sbom
from vibesecure.l0.scan import L0Result
from vibesecure.l1.components import find_components
from vibesecure.l1.dependencies import dependency_facts
from vibesecure.l1.manifests import read_declared
from vibesecure.l1.pipeline import ModelSetup, run_l1
from vibesecure.schema.evidence import Evidence, SyntaxSpan
from vibesecure.schema.finding import FixType, Severity
from vibesecure.schema.graph import NodeType

FIXTURE = Path(__file__).parent.parent / "fixtures" / "dependency-tree"
SBOM = Path(__file__).parent / "data" / "recorded" / "trivy-sbom.json"  # trivy 0.76.0 on the fixture


def facts():  # type: ignore[no-untyped-def]
    return parse_sbom(json.loads(SBOM.read_text(encoding="utf-8")))


def test_the_bill_of_materials_gives_each_lockfile_its_direct_dependencies_and_parents() -> None:
    by = {(f.lockfile, f.name): f for f in facts()}
    assert set(by) == {("web/package-lock.json", n) for n in ("express", "debug", "ms", "jest-mock")} | {("api/poetry.lock", n) for n in ("requests", "idna", "urllib3")}
    assert by[("web/package-lock.json", "express")].direct and not by[("web/package-lock.json", "debug")].direct
    assert by[("web/package-lock.json", "ms")].parents == ["debug", "jest-mock"]
    assert by[("api/poetry.lock", "urllib3")].parents == ["requests"] and by[("api/poetry.lock", "urllib3")].version == "2.0.7"


def test_dev_only_packages_and_the_chain_from_a_direct_dependency() -> None:
    deps = dependency_facts(facts(), read_declared(FIXTURE, list_files(FIXTURE))[0])
    assert deps["npm:jest-mock"].dev and deps["npm:jest-mock"].direct
    assert not deps["npm:ms"].dev  # needed by express through debug, not only by the dev tool
    assert deps["npm:ms"].via == ["express", "debug", "ms"] and deps["npm:ms"].pulled_in_by == ["debug", "jest-mock"]
    assert deps["pypi:urllib3"].via == ["requests", "urllib3"] and not deps["pypi:requests"].dev
    assert deps["pypi:idna"].lockfiles == ["api/poetry.lock"] and deps["pypi:idna"].versions == ["3.4"]


def test_components_are_manifest_folders_with_a_kind_from_their_name(tmp_path: Path) -> None:
    comps = {c.root: c for c in find_components(FIXTURE, list_files(FIXTURE))}
    assert set(comps) == {".", "api", "web"} and comps["web"].name == "dep-tree-web" and comps["api"].name == "dep-tree-api"
    root = tmp_path / "r"
    for f in ("pyproject.toml", "app/main.py", "docs/package.json", "docs/src/page.tsx", "examples/demo/requirements.txt",
              "node_modules/x/package.json", "services/api/pyproject.toml", "services/api/svc.py"):  # fmt: skip
        (root / f).parent.mkdir(parents=True, exist_ok=True)
        (root / f).write_text("{}" if f.endswith(".json") else "", encoding="utf-8")
    found = {c.root: c for c in find_components(root, list_files(root))}
    assert set(found) == {".", "docs", "examples/demo", "services/api"}  # node_modules is never a component
    assert (found["docs"].kind, found["examples/demo"].kind, found["services/api"].kind, found["."].kind) == ("docs", "example", "app", "app")
    assert found["docs"].languages == ["typescript"] and found["services/api"].files == 2 and found["."].files == 2


def test_the_map_gets_component_nodes_and_a_vulnerable_indirect_package_with_its_chain(tmp_path: Path) -> None:
    files = list_files(FIXTURE)
    vuln = build_finding(
        check_id="osv.GHSA-test", tool="osv-scanner", rule_id="GHSA-test", severity=Severity.HIGH, confidence=0.95, title="ms 2.0.0: GHSA-test",
        message="test", evidence=Evidence(file="web/package-lock.json", start_line=1, end_line=1, span=SyntaxSpan(node_type="file_level", start_byte=0, end_byte=0),
                                          extraction_method="osv"),
        node_ids=["npm:ms@2.0.0"], fix_type=FixType.MECHANICAL, attrs={"package": "ms", "ecosystem": "npm", "version": "2.0.0"},
    )  # fmt: skip
    l0 = L0Result(findings=[vuln], runs=[], coverage=build_coverage(files, []), dependencies=facts())
    store = SqliteGraphStore(tmp_path / "graph.db")
    l1 = run_l1(FIXTURE, files, store, None, l0=l0, models=ModelSetup(None, None, "m", "d", "no model"), fetch=None, work_dir=tmp_path / "w")
    ms = store.get_node("pkg:npm/ms")
    assert ms is not None and ms.attrs["state"] == "transitive" and ms.attrs["via"] == ["express", "debug", "ms"]
    assert vuln.id in store.findings_for_node("pkg:npm/ms") and ms.attrs["component"] == "web"
    comps = {n.attrs["root"]: n for n in store.nodes(NodeType.COMPONENT)}
    assert set(comps) == {".", "api", "web"} and comps["web"].attrs["name"] == "dep-tree-web"
    express = store.get_node("pkg:npm/express")
    assert express is not None and express.attrs["direct"] is True and express.attrs["dev"] is False
    assert {c.root for c in l1.components} == {".", "api", "web"} and l1.dependencies["npm:jest-mock"].dev
    store.close()


def test_the_manifest_decides_what_is_direct_and_the_project_itself_is_not_a_dependency() -> None:
    from vibesecure.l0.dependencies import DependencyFact
    from vibesecure.l1.manifests import Declared

    lock = "docs/yarn.lock"  # yarn: the reader marks every package direct and lists the project itself
    rows = [DependencyFact(ecosystem="npm", name=n, version="1.0.0", lockfile=lock, direct=True, parents=p)
            for n, p in (("my-docs", []), ("next", ["my-docs"]), ("react", ["next"]), ("eslint", ["my-docs"]))]  # fmt: skip
    declared = [Declared(ecosystem="npm", name="next", display="next", spec="^16", version=None, scope="prod", direct=True, source="docs/package.json"),
                Declared(ecosystem="npm", name="eslint", display="eslint", spec="^9", version=None, scope="dev", direct=True, source="docs/package.json")]  # fmt: skip
    deps = dependency_facts(rows, declared, own={"my-docs"})
    assert "npm:my-docs" not in deps
    assert deps["npm:next"].direct and not deps["npm:react"].direct and deps["npm:react"].via == ["next", "react"]
    assert deps["npm:eslint"].dev and not deps["npm:react"].dev and deps["npm:next"].pulled_in_by == []
