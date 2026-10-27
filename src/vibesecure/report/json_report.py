"""The JSON outputs of a scan, written next to graph.db in the output directory.

report.json          the verdict, every finding (code scanners and checks), what the judge suppressed
                     and why, which scanners and checks ran, coverage, model use and timings
security-view.json   the security view of the repo map (graph/view.py): the few nodes and paths that
                     matter for security and AI agents
graph.db             the whole repo map (SQLite), for tools and the `vibesecure graph` command

Both JSON files are deterministic for the same scan (sorted, no timestamps), so they can be
compared between scans.
"""

import json
from importlib.metadata import PackageNotFoundError, version
from pathlib import Path
from typing import Any

from vibesecure.graph.view import SecurityView
from vibesecure.l0.scan import L0Result
from vibesecure.l1.pipeline import L1Result
from vibesecure.l2.engine import L2Result
from vibesecure.report.verdict import ScanVerdict
from vibesecure.schema.finding import SEVERITY_RANK, Finding

REPORT_FORMAT = "vibesecure.report/1"
REPORT_FILE, VIEW_FILE, GRAPH_FILE = "report.json", "security-view.json", "graph.db"


def tool_version() -> str:
    try:
        return version("vibesecure")
    except PackageNotFoundError:
        return "unknown"


def _ordered(findings: list[Finding]) -> list[Finding]:
    return sorted(findings, key=lambda f: (-SEVERITY_RANK[f.severity], f.check_id, f.evidence.file, f.id))


def build_report(target: Path, verdict: ScanVerdict, l0: L0Result, l1: L1Result, l2: L2Result) -> dict[str, Any]:
    cg = l1.code_graph
    return {
        "format": REPORT_FORMAT,
        "tool": {"name": "vibesecure", "version": tool_version()},
        "target": str(target),
        "verdict": {"status": verdict.status, "text": verdict.text, "counts": verdict.counts, "did_not_run": verdict.did_not_run},
        "findings": [f.model_dump(mode="json") for f in _ordered([*l0.project_findings, *l2.findings])],
        "suppressed": [{"finding": f.model_dump(mode="json"), "prevented_by": quote} for f, quote in l2.suppressed],
        "vendored_findings": len(l0.vendored_findings),
        "scanners": [{"tool": r.tool, "version": r.version, "status": r.status.value, "detail": r.detail} for r in l0.runs],
        "checks": [
            {"id": r.check_id, "title": r.title, "ran": not r.not_run, "not_run": r.not_run, "candidates": r.candidates,
             "findings": r.findings, "suppressed": r.suppressed, "judged": r.judged, "not_shown_over_cap": r.over_cap}
            for r in l2.runs
        ],  # fmt: skip
        "coverage": {
            "languages": [{"language": c.language, "files": c.files, "analysed": c.analysed} for c in l0.coverage.languages],
            "files_not_analysed": len(l0.coverage.gap_files),
            "call_sites": cg.stats.call_sites if cg else 0,
            "call_sites_placed": l1.residue.placed_after,
            "not_placed": dict(sorted(l1.ledger.by_kind().items())),
        },
        "model_use": {
            "calls": l1.budget.calls, "input_tokens": l1.budget.input_tokens, "output_tokens": l1.budget.output_tokens,
            "cost_usd": round(l1.budget.cost_usd, 6), "by_step": {k: {"calls": n, "cost_usd": round(c, 6)} for k, (n, c) in sorted(l1.budget.by_kind.items())},
            "soft_cap_usd": l1.budget.soft_cap_usd, "hard_cap_usd": l1.budget.hard_cap_usd, "skipped": len(l1.budget.skipped),
        },  # fmt: skip
        "outputs": {"graph": GRAPH_FILE, "security_view": VIEW_FILE},
    }


def write_json(path: Path, data: Any) -> None:
    path.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def write_outputs(out_dir: Path, target: Path, verdict: ScanVerdict, l0: L0Result, l1: L1Result, l2: L2Result, view: SecurityView) -> list[Path]:
    report, view_path = out_dir / REPORT_FILE, out_dir / VIEW_FILE
    write_json(report, build_report(target, verdict, l0, l1, l2))
    write_json(view_path, view.model_dump(mode="json"))
    return [report, view_path, out_dir / GRAPH_FILE]
