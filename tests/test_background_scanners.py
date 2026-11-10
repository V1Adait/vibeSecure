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


def test_the_map_is_written_before_the_background_scanners_finish_and_their_findings_join_the_graph(tmp_path: Path, monkeypatch: Any) -> None:
    root, out = repo(tmp_path), tmp_path / "out"
    release = threading.Event()
    calls: list[tuple[str, ...]] = []

    def fake_l0(target: Path, work: Path, cache: Path, rules_dir: Any = None, fetch: Any = None, only: Any = None, background: bool = False) -> L0Result:
        calls.append(tuple(only or ()))
        if only == ("gitleaks",):
            return part(root, ["gitleaks"], [])
        # The background part: held until the map has been written. If the map waited for it, this would never return.
        assert release.wait(120), "the background scanners were waited for before the map was written"
        return part(root, [t for t in cli.L0_TOOLS if t != "gitleaks"], [finding("opengrep", "command-injection")])

    real_write = cli.write_pending

    def write_then_release(*args: Any, **kwargs: Any) -> Path:
        path = real_write(*args, **kwargs)
        release.set()  # the agent's items exist: the background part may now finish
        return path

    monkeypatch.setattr(cli, "run_l0", fake_l0)
    monkeypatch.setattr(cli, "write_pending", write_then_release)
    cli.scan(root, out, cache_dir=tmp_path / "cache", metadata_fetch=None)
    assert calls[0] == ("gitleaks",) and "gitleaks" not in calls[1]  # Gitleaks first and alone, the rest without it
    store = SqliteGraphStore(out / "graph.db")
    attached = [fid for n in store.nodes() for fid in store.findings_for_node(n.id)]
    assert attached and all(store.get_finding(fid) is not None for fid in attached)  # the background finding is in the graph
    store.close()
