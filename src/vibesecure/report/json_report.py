"""The files of a scan, written next to graph.db in the output directory.

report.json     the verdict, every finding (code scanners and the review), what the review refuted and why,
                which scanners ran, what the review still waits for, the shape of the map, timings
map.json        the map the scan drew (l1/floorplan.py): parts, connections, ways in, flows. It does not change
                between reviews; the page lays findings and answers on top of it (report/map_view.py)
graph.html      the map as bubbles, one self-contained page (report/html.py)
report.sarif    the same findings as SARIF 2.1.0 (sarif.py), for GitHub code scanning and other viewers
graph.db        the facts the map was drawn from (SQLite), for tools
run-stats.json  seconds per phase and per scanner (differs between runs, so it is kept out of report.json)

report.json and map.json are deterministic for the same scan (sorted, no timestamps).
"""

import json
from pathlib import Path
from typing import Any

from vibesecure.l0.scan import L0Result
from vibesecure.l0.scope import hidden_note
from vibesecure.l1.pending import PendingItem, count_by_kind
from vibesecure.l1.pipeline import L1Result
from vibesecure.l2.engine import L2Result
from vibesecure.report.common import ordered, tool_version
from vibesecure.report.html import HTML_FILE, write_html
from vibesecure.report.map_view import MAP_FILE, load_view
from vibesecure.report.sarif import SARIF_FILE, write_sarif
from vibesecure.report.verdict import ScanVerdict
from vibesecure.schema.finding import Finding

REPORT_FORMAT = "vibesecure.report/1"
STATS_FORMAT = "vibesecure.run-stats/1"
REPORT_FILE, GRAPH_FILE, STATS_FILE, L0_FILE = "report.json", "graph.db", "run-stats.json", "l0.json"
SUMMARY_FILE = "summary.json"  # no longer written (the map replaced the overview); readers treat a missing file as "none"


def build_report(target: Path, verdict: ScanVerdict, l0: L0Result, l1: L1Result, l2: L2Result, pending: list[PendingItem],
                 hidden: list[Finding] | None = None, l1_not_run: list[str] | None = None) -> dict[str, Any]:  # fmt: skip
    ledger = l2.assumptions
    return {
        "format": REPORT_FORMAT,
        "tool": {"name": "vibesecure", "version": tool_version()},
        "target": str(target),
        "verdict": {"status": verdict.status, "text": verdict.text, "counts": verdict.counts, "disputed": verdict.disputed, "did_not_run": verdict.did_not_run},
        "findings": [f.model_dump(mode="json") for f in ordered([*l0.project_findings, *l1.registry.findings, *l2.findings])],
        "suppressed": [{"finding": f.model_dump(mode="json"), "prevented_by": quote} for f, quote in l2.suppressed],
        # What each area of the code assumes and which of those assumptions a second reader could not refute.
        "assumptions": {"summary": ledger.summary(), "areas": dict(sorted(ledger.areas.items())), "claims": [c.as_json() for c in ledger.claims]} if ledger is not None else None,
        "vendored_findings": len(l0.vendored_findings),
        # Findings about the docs site and dev-only packages: not in the verdict counts, kept here in full (l0/scope.py).
        "hidden_findings": {"note": hidden_note(hidden or []), "count": len(hidden or []), "findings": [f.model_dump(mode="json") for f in ordered(hidden or [])]},
        "scanners": [{"tool": r.tool, "version": r.version, "status": r.status.value, "detail": r.detail} for r in l0.runs],
        "coverage": {
            "languages": [{"language": c.language, "files": c.files, "analysed": c.analysed} for c in l0.coverage.languages],
            "files_not_analysed": len(l0.coverage.gap_files),
            "l1_not_run": list(l1_not_run or []),  # kept so applying answers later can say the same in the verdict
            "stages_not_run": [*l1.failed, *l2.not_run],
        },
        "map": {key: value for key, value in l1.floorplan.get("stats", {}).items()},
        "components": [{"root": c.root, "kind": c.kind, "name": c.name, "languages": c.languages, "files": c.files, "manifests": c.manifests} for c in l1.components],
        "environment_variables": [{"name": e.name, **{k: v for k, v in e.attrs().items() if k not in ("kind", "files", "defined_in")}} for e in l1.env_inputs],
        "pending_review": {
            "total": len(pending), "by_kind": count_by_kind(pending),
            "items": [{"kind": i.kind, "id": i.id, "subject": i.subject, "why": i.why, "file": i.file, "line": i.line} for i in pending[:200]],
        },
        "dependency_tree": {"locked_packages": len(l1.dependencies), "direct": sum(d.direct for d in l1.dependencies.values()),
                            "dev_only": sum(d.dev for d in l1.dependencies.values()), "note": l0.dependency_note},
        "outputs": {"graph": GRAPH_FILE, "map": MAP_FILE, "graph_page": HTML_FILE, "sarif": SARIF_FILE, "run_stats": STATS_FILE},
    }  # fmt: skip


def build_run_stats(l0: L0Result, l1: L1Result, l0_seconds: float = 0.0, review_seconds: float = 0.0) -> dict[str, Any]:
    return {
        "format": STATS_FORMAT,
        "seconds": {"l0_scanners": round(l0_seconds, 2), **{f"map: {k}": round(v, 2) for k, v in l1.timings.items()}, "review": round(review_seconds, 2)},
        "scanners": {r.tool: round(r.duration_s, 2) for r in l0.runs},
    }  # fmt: skip


def write_json(path: Path, data: Any) -> None:
    path.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def write_page(out_dir: Path, name: str) -> Path | None:
    """graph.html from the files in `out_dir` (the map, the report, the answers). None when the folder holds no map."""
    view = load_view(out_dir)
    return write_html(out_dir / HTML_FILE, view, name) if view is not None else None


def write_outputs(out_dir: Path, target: Path, verdict: ScanVerdict, l0: L0Result, l1: L1Result, l2: L2Result, pending: list[PendingItem],
                  l0_seconds: float = 0.0, review_seconds: float = 0.0, hidden: list[Finding] | None = None,
                  l1_not_run: list[str] | None = None) -> list[Path]:  # fmt: skip
    report, sarif, stats, map_file = out_dir / REPORT_FILE, out_dir / SARIF_FILE, out_dir / STATS_FILE, out_dir / MAP_FILE
    write_json(map_file, l1.floorplan)
    (out_dir / L0_FILE).write_text(l0.model_dump_json(), encoding="utf-8")  # so answers can be applied later without scanning again
    write_json(report, build_report(target, verdict, l0, l1, l2, pending, hidden, l1_not_run))
    write_sarif(sarif, l0, l2, l1.registry.findings)
    page = write_page(out_dir, target.name or str(target))
    write_json(stats, build_run_stats(l0, l1, l0_seconds, review_seconds))
    return [report, sarif, *([page] if page else []), map_file, stats, out_dir / GRAPH_FILE]
