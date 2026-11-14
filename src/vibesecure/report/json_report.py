"""The files of a scan, written in the output directory.

report.json     the verdict, every finding of the code scanners and the security review, which scanners ran, coverage,
                and the review's coverage of the OWASP lists and the findings its refuter dismissed
report.sarif    the same findings as SARIF 2.1.0 (sarif.py), for GitHub code scanning and other viewers
run-stats.json  seconds per scanner and the review's tokens per part (differ between runs, so kept out of report.json)
l0.json         the scanners' full result

The map has its own files in the same folder, written by `vibesecure map` (l1/fpscan/pipeline.py) as the coding agent
works: scan.json, architecture.json, graph.json and, when it is done, graph.html.

report.json is deterministic for the same scan (sorted, no timestamps).
"""

import json
from pathlib import Path
from typing import Any

from vibesecure.l0.scan import L0Result
from vibesecure.l0.scope import hidden_note
from vibesecure.report.common import ordered, tool_version
from vibesecure.report.html import HTML_FILE, write_graph_html
from vibesecure.report.sarif import SARIF_FILE, write_sarif
from vibesecure.report.verdict import ScanVerdict, review_findings
from vibesecure.schema.finding import Finding

REPORT_FORMAT = "vibesecure.report/2"
STATS_FORMAT = "vibesecure.run-stats/2"
REPORT_FILE, STATS_FILE, L0_FILE = "report.json", "run-stats.json", "l0.json"
MAP_GRAPH_FILE = "graph.json"  # the map's data (l1/fpscan/build.py); graph.html is drawn from it
SUMMARY_FILE = "summary.json"  # no longer written; readers treat a missing file as "none"


def review_section(review: dict[str, Any] | None) -> dict[str, Any]:
    if review is None:
        return {"status": "not_run"}
    return {k: review.get(k) for k in ("status", "error", "models", "coverage", "dismissed", "rejected", "secret_files_blocked")}


def build_report(target: Path, verdict: ScanVerdict, l0: L0Result, hidden: list[Finding] | None = None, review: dict[str, Any] | None = None) -> dict[str, Any]:
    return {
        "format": REPORT_FORMAT,
        "tool": {"name": "vibesecure", "version": tool_version()},
        "target": str(target),
        "verdict": {"status": verdict.status, "text": verdict.text, "counts": verdict.counts, "disputed": verdict.disputed, "did_not_run": verdict.did_not_run},
        "findings": [f.model_dump(mode="json") for f in ordered([*l0.project_findings, *review_findings(review)])],
        "review": review_section(review),
        "vendored_findings": len(l0.vendored_findings),
        # Findings about the docs site: not in the verdict counts, kept here in full (l0/scope.py).
        "hidden_findings": {"note": hidden_note(hidden or []), "count": len(hidden or []), "findings": [f.model_dump(mode="json") for f in ordered(hidden or [])]},
        "scanners": [{"tool": r.tool, "version": r.version, "status": r.status.value, "detail": r.detail} for r in l0.runs],
        "coverage": {
            "languages": [{"language": c.language, "files": c.files, "analysed": c.analysed} for c in l0.coverage.languages],
            "files_not_analysed": len(l0.coverage.gap_files),
        },
        "outputs": {"map": MAP_GRAPH_FILE, "graph_page": HTML_FILE, "sarif": SARIF_FILE, "run_stats": STATS_FILE},
    }  # fmt: skip


def build_run_stats(l0: L0Result, l0_seconds: float = 0.0, review: dict[str, Any] | None = None) -> dict[str, Any]:
    stats: dict[str, Any] = {
        "format": STATS_FORMAT,
        "seconds": {"l0_scanners": round(l0_seconds, 2)},
        "scanners": {r.tool: round(r.duration_s, 2) for r in l0.runs},
    }
    if review is not None:
        stats["seconds"]["review"] = review.get("seconds")
        stats["review_tokens"] = review.get("usage")
    return stats


def write_json(path: Path, data: Any) -> None:
    path.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def write_page(out_dir: Path, name: str) -> Path | None:
    """graph.html drawn again from the map's graph.json. None when the map is not built yet."""
    try:
        graph = json.loads((out_dir / MAP_GRAPH_FILE).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return write_graph_html(out_dir / HTML_FILE, graph, name) if isinstance(graph, dict) else None


def write_outputs(out_dir: Path, target: Path, verdict: ScanVerdict, l0: L0Result, l0_seconds: float = 0.0, hidden: list[Finding] | None = None,
                  review: dict[str, Any] | None = None) -> list[Path]:  # fmt: skip
    report, sarif, stats = out_dir / REPORT_FILE, out_dir / SARIF_FILE, out_dir / STATS_FILE
    (out_dir / L0_FILE).write_text(l0.model_dump_json(), encoding="utf-8")
    write_json(report, build_report(target, verdict, l0, hidden, review))
    write_sarif(sarif, l0, review_findings(review))
    write_json(stats, build_run_stats(l0, l0_seconds, review))
    return [report, sarif, stats]
