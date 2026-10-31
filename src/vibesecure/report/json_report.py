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
from vibesecure.l0.scope import hidden_note
from vibesecure.schema.finding import Finding
from vibesecure.l1.pipeline import L1Result
from vibesecure.l2.engine import L2Result
from vibesecure.l1.pending import count_by_kind
from vibesecure.report.verdict import ScanVerdict
from vibesecure.graph.atoms import build_atom_graph
from vibesecure.report.common import ordered, tool_version
from vibesecure.report.html import HTML_FILE, write_html
SUMMARY_FILE = "summary.json"
from vibesecure.report.sarif import SARIF_FILE, write_sarif

REPORT_FORMAT = "vibesecure.report/1"
STATS_FORMAT = "vibesecure.run-stats/1"
REPORT_FILE, VIEW_FILE, GRAPH_FILE, STATS_FILE = "report.json", "security-view.json", "graph.db", "run-stats.json"


def build_report(target: Path, verdict: ScanVerdict, l0: L0Result, l1: L1Result, l2: L2Result, hidden: list[Finding] | None = None) -> dict[str, Any]:
    cg = l1.code_graph
    return {
        "format": REPORT_FORMAT,
        "tool": {"name": "vibesecure", "version": tool_version()},
        "target": str(target),
        "verdict": {"status": verdict.status, "text": verdict.text, "counts": verdict.counts, "disputed": verdict.disputed, "did_not_run": verdict.did_not_run},
        "findings": [f.model_dump(mode="json") for f in ordered([*l0.project_findings, *l1.registry.findings, *l1.mcp_scan.findings, *l2.findings])],
        "suppressed": [{"finding": f.model_dump(mode="json"), "prevented_by": quote} for f, quote in l2.suppressed],
        "vendored_findings": len(l0.vendored_findings),
        # Findings about the docs site and dev-only packages: not in the verdict counts, kept here in full (l0/scope.py).
        "hidden_findings": {"note": hidden_note(hidden or []), "count": len(hidden or []), "findings": [f.model_dump(mode="json") for f in ordered(hidden or [])]},
        "scanners": [{"tool": r.tool, "version": r.version, "status": r.status.value, "detail": r.detail} for r in l0.runs],
        "checks": [
            {"id": r.check_id, "title": r.title, "ran": not r.not_run, "not_run": r.not_run, "candidates": r.candidates,
             "findings": r.findings, "suppressed": r.suppressed, "judged": r.judged, "not_shown_over_cap": r.over_cap, "coverage": r.coverage}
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
        "components": [{"root": c.root, "kind": c.kind, "name": c.name, "languages": c.languages, "files": c.files, "manifests": c.manifests}
                       for c in l1.components],
        "environment_variables": [{"name": e.name, **{k: v for k, v in e.attrs().items() if k not in ("kind", "files", "defined_in")}}
                                  for e in l1.env_inputs],
        "entry_points": [{"function": p.function, "kind": p.kind, "via": p.via, "file": p.file, "line": p.line, "confidence": p.confidence}
                         for p in l1.launch_points],
        "command_line_flags": [{"name": f.name, "aliases": list(f.names), "positional": f.positional, "required": f.required, "has_default": f.has_default,
                                "takes_value": f.takes_value, "secret_like": f.secret_like, "file": f.file, "line": f.line} for f in l1.cli_inputs.flags],
        "tool_descriptions": {"ran": l1.mcp_scan.ran, "not_run_reason": l1.mcp_scan.not_run_reason, "tools_scanned": l1.mcp_scan.tools_scanned, "prompts_scanned": l1.mcp_scan.prompts_scanned,
                              "scanner": "cisco-ai-mcp-scanner 4.8.7 (static, yara)", "flagged": len(l1.mcp_scan.findings)},
        "pending_review": {
            "total": len(l1.pending) + len(l2.pending), "by_kind": count_by_kind([*l1.pending, *l2.pending]),
            "label_sources": l1.labels.by_source(),
            "items": [{"kind": i.kind, "id": i.id, "subject": i.subject, "why": i.why, "file": i.file, "line": i.line} for i in [*l1.pending, *l2.pending][:200]],
        },
        "role_labels": {"summary": l1.harness.roles.summary(), "asked": l1.harness.roles.asked, "rejected": l1.harness.roles.rejected,
                        "labels": [{"function": f, "role": r.role, "operation": r.operation, "failure": r.failure, "neutralises": list(r.neutralises),
                                    "confidence": r.confidence, "quote": r.quote} for f, r in sorted(l1.harness.roles.labels.items())],
                        "unreviewed": sorted(l1.harness.roles.unreviewed)},
        "test_intent": {"functions_with_tests": len(l1.test_intent), "test_cases": len({t for i in l1.test_intent.values() for t in i.tests}),
                        "functions": {f: i.attrs() for f, i in sorted(l1.test_intent.items())}},
        "dependency_tree": {"locked_packages": len(l1.dependencies), "direct": sum(d.direct for d in l1.dependencies.values()),
                            "dev_only": sum(d.dev for d in l1.dependencies.values()), "note": l0.dependency_note},
        "outputs": {"graph": GRAPH_FILE, "graph_page": HTML_FILE, "security_view": VIEW_FILE, "sarif": SARIF_FILE, "run_stats": STATS_FILE},
    }


def build_run_stats(l0: L0Result, l1: L1Result, l0_seconds: float = 0.0, l2_seconds: float = 0.0) -> dict[str, Any]:
    """Time and cost of this run, per phase and per kind of model call. Differs between runs, so it
    is kept out of report.json."""
    b = l1.budget
    steps = sorted(set(b.by_kind) | set(b.seconds_by_kind))
    return {
        "format": STATS_FORMAT,
        "models": l1.models.note,
        "seconds": {"l0_scanners": round(l0_seconds, 2), **{f"l1: {k}": round(v, 2) for k, v in l1.timings.items()}, "l2_checks": round(l2_seconds, 2)},
        "l1_cost_usd": {k: round(v, 6) for k, v in l1.dollars.items()},
        "scanners": {r.tool: round(r.duration_s, 2) for r in l0.runs},
        "model_steps": {
            k: {"calls": b.by_kind.get(k, (0, 0.0))[0], "cost_usd": round(b.by_kind.get(k, (0, 0.0))[1], 6),
                "call_seconds": round(b.seconds_by_kind.get(k, 0.0), 2)}
            for k in steps
        },
        "total_cost_usd": round(b.cost_usd, 6),
        "cap_usd": b.hard_cap_usd,
        "skipped_over_budget": len(b.skipped),
        "note": "call_seconds add up the time each call waited on the model; calls run in parallel, so they can exceed the phase's own time",
    }  # fmt: skip


def write_json(path: Path, data: Any) -> None:
    path.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def write_outputs(out_dir: Path, target: Path, verdict: ScanVerdict, l0: L0Result, l1: L1Result, l2: L2Result, view: SecurityView,
                  l0_seconds: float = 0.0, l2_seconds: float = 0.0, summary: dict[str, Any] | None = None,
                  hidden: list[Finding] | None = None) -> list[Path]:
    report, view_path, sarif, stats = out_dir / REPORT_FILE, out_dir / VIEW_FILE, out_dir / SARIF_FILE, out_dir / STATS_FILE
    write_json(report, build_report(target, verdict, l0, l1, l2, hidden))
    write_json(view_path, view.model_dump(mode="json"))
    write_sarif(sarif, l0, l2, [*l1.registry.findings, *l1.mcp_scan.findings])
    page = write_html(out_dir / HTML_FILE, build_atom_graph(view), target.name or str(target), summary)
    if summary is not None:
        write_json(out_dir / SUMMARY_FILE, summary)  # so `vibesecure graph --html` can rebuild the page later
    write_json(stats, build_run_stats(l0, l1, l0_seconds, l2_seconds))
    return [report, sarif, page, view_path, stats, out_dir / GRAPH_FILE]
