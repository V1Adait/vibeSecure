"""The JSON outputs of a scan, written next to graph.db in the output directory.

report.json          the verdict, every finding (code scanners and checks), what the judge suppressed
                     and why, which scanners and checks ran, coverage, model use and timings
security-view.json   the security view of the repo map (graph/view.py): the few nodes and paths that
                     matter for security and AI agents
graph.html           the interactive graph: atoms in molecules, one card per atom (graph/atoms.py, report/html.py)
report.sarif         the same findings as SARIF 2.1.0 (sarif.py), for GitHub code scanning and other viewers
graph.db             the whole repo map (SQLite), for tools and the `vibesecure graph` command

The JSON files are deterministic for the same scan (sorted, no timestamps), so they can be
compared between scans.
"""

import json
from pathlib import Path
from typing import Any

from vibesecure.graph.view import SecurityView
from vibesecure.l0.scan import L0Result
from vibesecure.l1.pipeline import L1Result
from vibesecure.l2.engine import L2Result
from vibesecure.report.verdict import ScanVerdict
from vibesecure.graph.atoms import build_atom_graph
from vibesecure.report.common import ordered, tool_version
from vibesecure.report.html import HTML_FILE, write_html
from vibesecure.report.sarif import SARIF_FILE, write_sarif

REPORT_FORMAT = "vibesecure.report/1"
REPORT_FILE, VIEW_FILE, GRAPH_FILE = "report.json", "security-view.json", "graph.db"


def build_report(target: Path, verdict: ScanVerdict, l0: L0Result, l1: L1Result, l2: L2Result) -> dict[str, Any]:
    cg = l1.code_graph
    return {
        "format": REPORT_FORMAT,
        "tool": {"name": "vibesecure", "version": tool_version()},
        "target": str(target),
        "verdict": {"status": verdict.status, "text": verdict.text, "counts": verdict.counts, "did_not_run": verdict.did_not_run},
        "findings": [f.model_dump(mode="json") for f in ordered([*l0.project_findings, *l2.findings])],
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
        "outputs": {"graph": GRAPH_FILE, "graph_page": HTML_FILE, "security_view": VIEW_FILE, "sarif": SARIF_FILE},
    }


def write_json(path: Path, data: Any) -> None:
    path.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def write_outputs(out_dir: Path, target: Path, verdict: ScanVerdict, l0: L0Result, l1: L1Result, l2: L2Result, view: SecurityView) -> list[Path]:
    report, view_path, sarif = out_dir / REPORT_FILE, out_dir / VIEW_FILE, out_dir / SARIF_FILE
    write_json(report, build_report(target, verdict, l0, l1, l2))
    write_json(view_path, view.model_dump(mode="json"))
    write_sarif(sarif, l0, l2)
    page = write_html(out_dir / HTML_FILE, build_atom_graph(view), target.name or str(target))
    return [report, sarif, page, view_path, out_dir / GRAPH_FILE]
