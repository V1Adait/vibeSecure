"""Scanners in the background: Gitleaks first, the map and the checks without waiting for the rest, then the rest joined
into the same graph (decided 2026-10-31: scanners never block)."""

import threading
from pathlib import Path
from typing import Any

import vibesecure.cli.main as cli
from vibesecure.graph.sqlite_store import SqliteGraphStore
from vibesecure.l0.coverage import build_coverage, list_files
from vibesecure.l0.scan import L0Result, combine
from vibesecure.l0.types import ToolRun, ToolStatus
from vibesecure.schema.evidence import Evidence, SyntaxSpan
from vibesecure.schema.finding import Finding, FixType, Layer, Severity, stable_finding_id

APP = "import os\n\ndef handler(name):\n    return os.system('ls ' + name)\n"


def finding(tool: str, check: str, file: str = "app.py", line: int = 4) -> Finding:
    ev = Evidence(file=file, start_line=line, end_line=line, span=SyntaxSpan(node_type="x", start_byte=0, end_byte=1), extraction_method="t")
    nodes = [f"{file}::handler"]
    return Finding(
        id=stable_finding_id(check, file, nodes), check_id=check, layer=Layer.L0, severity=Severity.HIGH, confidence=0.8,
        title=check, message=check, source_tool=tool, evidence=ev, node_ids=nodes, fix_type=FixType.GUIDANCE,
    )  # fmt: skip


def part(root: Path, tools: list[str], found: list[Finding]) -> L0Result:
    runs = [ToolRun(tool=t, status=ToolStatus.OK, scanned_files=["app.py"]) for t in tools]
    return L0Result(findings=found, runs=runs, coverage=build_coverage(list_files(root), runs), raw=found)


def repo(tmp_path: Path) -> Path:
    root = tmp_path / "repo"
    root.mkdir()
    (root / "app.py").write_text(APP, encoding="utf-8")
    return root


def test_two_parts_of_a_run_combine_as_one_run(tmp_path: Path) -> None:
    root = repo(tmp_path)
    first = part(root, ["gitleaks"], [finding("gitleaks", "generic-api-key", line=1)])
    second = part(root, ["opengrep", "bandit"], [finding("opengrep", "command-injection"), finding("bandit", "B605")])
    both = combine(root, first, second)
    assert [r.tool for r in both.runs] == ["opengrep", "bandit", "gitleaks"]  # the usual tool order, whatever ran first
    assert {f.source_tool for f in both.findings} >= {"gitleaks"} and len(both.raw) == 3
    assert both.complete
