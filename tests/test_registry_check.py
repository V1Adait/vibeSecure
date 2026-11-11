"""The registry existence check, against a fake registry (tests never touch the network)."""

import io
import json
import urllib.error
from datetime import UTC, datetime
from email.message import Message
from pathlib import Path

from vibesecure.cache.content_hash_cache import ContentHashCache
from vibesecure.graph.sqlite_store import SqliteGraphStore
from vibesecure.l0.coverage import list_files
from vibesecure.l1.inventory import build_inventory
from vibesecure.l1.pipeline import run_l1
from vibesecure.l1.registry_check import CHECK_MISSING, CHECK_NEW, check_registry
from vibesecure.l2.engine import L2Result
from vibesecure.report.verdict import ISSUES_FOUND, combined_verdict
from vibesecure.l0.coverage import build_coverage
from vibesecure.l0.scan import L0Result
from vibesecure.l0.types import ToolRun, ToolStatus


def l0_for(files: list[str], runs: list[ToolRun] | None = None) -> L0Result:
    ok = [ToolRun(tool="opengrep", status=ToolStatus.OK, scanned_files=[f for f in files if f.endswith((".ts", ".py"))])]
    return L0Result(findings=[], runs=runs if runs is not None else ok, coverage=build_coverage(files, runs if runs is not None else ok))

NOW = datetime(2026, 10, 28, tzinfo=UTC)
OLD = {"time": {"created": "2015-01-01T00:00:00Z"}}


def not_found(url: str) -> urllib.error.HTTPError:
    return urllib.error.HTTPError(url, 404, "Not Found", Message(), io.BytesIO(b""))


class Registry:
    """npm and PyPI documents by package name; anything else is a 404. Records every URL asked."""

    def __init__(self, npm: dict[str, object] | None = None, pypi: dict[str, object] | None = None, broken: set[str] | None = None) -> None:
        self.npm, self.pypi, self.broken = npm or {}, pypi or {}, broken or set()
        self.asked: list[str] = []

    def __call__(self, url: str) -> bytes:
        self.asked.append(url)
        if url.startswith("https://registry.npmjs.org/"):
            name = url.removeprefix("https://registry.npmjs.org/").replace("%2F", "/")
            doc = self.npm.get(name)
        else:
            name = url.removeprefix("https://pypi.org/pypi/").split("/")[0]
            doc = self.pypi.get(name)
        if name in self.broken:
            raise urllib.error.URLError("timed out")
        if doc == "huge":
            raise ValueError("response too large")
        if doc is None:
            raise not_found(url)
        return json.dumps(doc).encode()


def pypi_doc(first: str) -> dict[str, object]:
    return {"info": {}, "releases": {"1.0": [{"upload_time_iso_8601": f"{first}T10:00:00Z"}], "0.1": []}}


def repo(tmp: Path, files: dict[str, str]) -> Path:
    root = tmp / "repo"
    for name, text in files.items():
        (root / name).parent.mkdir(parents=True, exist_ok=True)
        (root / name).write_text(text, encoding="utf-8")
    return root


def run(root: Path, fetch: Registry | None, cache: ContentHashCache | None = None):  # type: ignore[no-untyped-def]
    files = list_files(root)
    return check_registry(root, files, build_inventory(root, files), fetch, cache, now=NOW)


NPM_APP = {
    "package.json": json.dumps({"name": "my-app", "dependencies": {"express": "^4.0.0", "expresss-auth-helper": "^1.0.0", "fresh-pkg": "1.0.0"}}, indent=2),
    "index.js": "const express = require('express');\nconst helper = require('expresss-auth-helper');\nconst f = require('fresh-pkg');\nconst left = require('left-padx');\n",
}


def test_a_declared_package_that_does_not_exist_is_a_high_finding_on_its_manifest_line(tmp_path: Path) -> None:
    root = repo(tmp_path, NPM_APP)
    result = run(root, Registry(npm={"express": OLD, "fresh-pkg": {"time": {"created": "2026-10-20T00:00:00Z"}}}))
    by_check = {(f.check_id, f.attrs["package"]): f for f in result.findings}
    missing = by_check[(CHECK_MISSING, "expresss-auth-helper")]
    assert missing.severity.value == "high" and missing.evidence.file == "package.json" and not missing.needs_verification
    span = missing.evidence.span
    assert span is not None and span.start_byte is not None
    assert (root / "package.json").read_bytes()[span.start_byte : span.end_byte] == b"expresss-auth-helper"
    assert missing.node_ids == ["pkg:npm/expresss-auth-helper"] and missing.layer.value == "l1"


def test_an_undeclared_import_of_a_missing_package_is_found_at_the_import(tmp_path: Path) -> None:
    result = run(repo(tmp_path, NPM_APP), Registry(npm={"express": OLD, "fresh-pkg": OLD}))
    f = next(f for f in result.findings if f.attrs["package"] == "left-padx")
    assert f.check_id == CHECK_MISSING and f.severity.value == "medium" and f.evidence.file == "index.js" and f.evidence.start_line == 4


def test_a_package_first_published_days_ago_is_a_finding_to_verify(tmp_path: Path) -> None:
    result = run(repo(tmp_path, NPM_APP), Registry(npm={"express": OLD, "fresh-pkg": {"time": {"created": "2026-10-20T00:00:00Z"}}}))
    new = next(f for f in result.findings if f.check_id == CHECK_NEW)
    assert new.attrs["package"] == "fresh-pkg" and new.needs_verification and "8 day(s) ago" in new.title
    assert "express" not in {f.attrs["package"] for f in result.findings}  # an established package is fine
    assert result.checked == 4 and result.new == ["npm:fresh-pkg"]


def test_python_manifests_are_checked_too(tmp_path: Path) -> None:
    root = repo(tmp_path, {"requirements.txt": "requests==2.31.0\nlangchain-magic-tools>=0.1\n", "app.py": "import requests\n"})
    result = run(root, Registry(pypi={"requests": pypi_doc("2011-02-14")}))
    (f,) = result.findings
    assert f.attrs["package"] == "langchain-magic-tools" and f.attrs["registry"] == "PyPI" and f.evidence.file == "requirements.txt" and f.evidence.start_line == 2


def test_dependencies_not_from_the_registry_and_the_repos_own_packages_are_not_looked_up(tmp_path: Path) -> None:
    root = repo(tmp_path, {
        "package.json": json.dumps({"name": "web", "dependencies": {"a": "file:../a", "b": "github:me/b", "c": "workspace:*", "d": "npm:express@4", "e": "git+https://x/e.git", "shared": "^1.0.0"}}),
        "packages/shared/package.json": json.dumps({"name": "shared"}),
        "pyproject.toml": '[tool.poetry.dependencies]\npython = "^3.12"\nmylib = { git = "https://example.com/mylib.git" }\nlocal = { path = "../local" }\n',
    })  # fmt: skip
    fetch = Registry()
    result = run(root, fetch)
    assert fetch.asked == [] and result.findings == []


def test_a_private_registry_turns_a_missing_name_into_a_note(tmp_path: Path) -> None:
    root = repo(tmp_path, {
        "package.json": json.dumps({"name": "app", "dependencies": {"@acme/secret-sdk": "^2.0.0"}}),
        ".npmrc": "@acme:registry=https://npm.acme.internal/\n",
        "requirements.txt": "--extra-index-url https://pypi.acme.internal/simple\nacme-internal-tools==1.0\n",
    })  # fmt: skip
    result = run(root, Registry())
    assert result.findings == [] and len(result.notes) == 2 and all("private registry" in n for n in result.notes)


def test_a_failed_lookup_is_reported_as_unchecked_and_no_network_means_the_check_did_not_run(tmp_path: Path) -> None:
    root = repo(tmp_path, NPM_APP)
    result = run(root, Registry(npm={"express": OLD}, broken={"fresh-pkg", "expresss-auth-helper", "left-padx"}))
    assert result.ran and len(result.not_checked) == 3 and all("no answer" in n for n in result.not_checked)
    assert {f.attrs["package"] for f in result.findings} == set()  # nothing unchecked is reported as missing, or as safe
    offline = run(root, None)
    assert not offline.ran and "no network" in offline.summary()


def test_a_huge_registry_document_means_an_established_package(tmp_path: Path) -> None:
    root = repo(tmp_path, {"package.json": json.dumps({"name": "x", "dependencies": {"react": "^18.0.0"}})})
    result = run(root, Registry(npm={"react": "huge"}))
    assert result.findings == [] and result.checked == 1


def test_answers_are_cached_so_a_second_scan_asks_nothing(tmp_path: Path) -> None:
    root = repo(tmp_path, NPM_APP)
    cache = ContentHashCache(tmp_path / "cache")
    first = Registry(npm={"express": OLD, "fresh-pkg": OLD})
    run(root, first, cache)
    second = Registry(npm={"express": OLD, "fresh-pkg": OLD})
    again = run(root, second, cache)
    assert first.asked and second.asked == [] and {f.attrs["package"] for f in again.findings} == {"expresss-auth-helper", "left-padx"}
    cache.close()


def test_the_finding_id_does_not_move_when_lines_are_added_above(tmp_path: Path) -> None:
    root = repo(tmp_path, NPM_APP)
    fetch = Registry(npm={"express": OLD, "fresh-pkg": OLD})
    before = {f.attrs["package"]: f.id for f in run(root, fetch).findings}
    data = json.loads((root / "package.json").read_text())
    (root / "package.json").write_text(json.dumps({"description": "added", **data}, indent=4), encoding="utf-8")
    (root / "index.js").write_text("// a new first line\n\n" + (root / "index.js").read_text(), encoding="utf-8")
    after = {f.attrs["package"]: f.id for f in run(root, fetch).findings}
    assert before == after and len(after) == 2


def test_the_scan_stores_the_finding_on_the_package_node_and_the_verdict_counts_it(tmp_path: Path) -> None:
    root = repo(tmp_path, NPM_APP)
    store = SqliteGraphStore(tmp_path / "graph.db")
    files = list_files(root)
    l1 = run_l1(root, files, store, None, fetch=Registry(npm={"express": OLD, "fresh-pkg": OLD}))
    finding = next(f for f in l1.registry.findings if f.attrs["package"] == "expresss-auth-helper")
    assert finding.id in store.findings_for_node("pkg:npm/expresss-auth-helper")
    store.close()
    verdict = combined_verdict(l0_for(files), L2Result(), l1.registry.findings)
    assert verdict.status == ISSUES_FOUND and "2 from the package registry check" in verdict.text


LOCK = """[[package]]
name = "pyyaml"
version = "6.0"

[[package]]
name = "opentelemetry-api"
version = "1.0"

[[package]]
name = "langchain"
version = "0.3"
"""


def test_an_import_name_provided_by_a_locked_package_is_a_note_but_an_invented_one_is_not(tmp_path: Path) -> None:
    root = repo(tmp_path, {"poetry.lock": LOCK, "app.py": "import yaml\nimport opentelemetry\nimport langchain_magic\n"})
    result = run(root, Registry())
    assert [f.attrs["package"] for f in result.findings] == ["langchain-magic"]  # `langchain` in the lock does not cover an invented longer name
    assert sorted(n.split("; ")[1].split(",")[0] for n in result.notes) == ["opentelemetry-api", "pyyaml"]
