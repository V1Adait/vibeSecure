"""Put the coding agent's answers into a finished scan without scanning again.

The review (l2/engine.py) is cheap: it reads the stored map and graph, the answers and the code of the
areas. So after answers are recorded the claims are decided again from every stored answer, and the
report, the SARIF file, the queue of open items and the graph page are rewritten. What the scanners
found (l0.json) and what the map drew (map.json) are not touched.
"""

import json
from pathlib import Path
from typing import Any

from vibesecure.cli.runs import record_run
from vibesecure.graph.sqlite_store import SqliteGraphStore
from vibesecure.l0.scan import L0Result
from vibesecure.l1.answers import AnswerStore
from vibesecure.l1.pipeline import redactions
from vibesecure.l1.review import write_pending
from vibesecure.l2.assumptions import CHECK
from vibesecure.l2.engine import run_review
from vibesecure.report.json_report import GRAPH_FILE, L0_FILE, REPORT_FILE, write_json, write_page
from vibesecure.report.map_view import MAP_FILE
from vibesecure.report.sarif import SARIF_FILE, write_sarif
from vibesecure.report.verdict import combined_verdict
from vibesecure.report.common import ordered
from vibesecure.schema.finding import Finding


def _load(path: Path) -> dict[str, Any]:
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"{path.name} is not a scan file")
    return data


def apply_answers(out_dir: Path, cache_dir: Path | None = None) -> dict[str, Any]:
    """Decide the claims again from the stored answers and rewrite what depends on them. Returns the new verdict's numbers."""
    out_dir = out_dir.resolve()
    for name in (REPORT_FILE, L0_FILE, MAP_FILE, GRAPH_FILE):
        if not (out_dir / name).is_file():
            raise ValueError(f"no finished scan in {out_dir} (missing {name}); run `vibesecure scan` first")
    report = _load(out_dir / REPORT_FILE)
    target = Path(str(report["target"]))
    l0 = L0Result.model_validate_json((out_dir / L0_FILE).read_text(encoding="utf-8"))
    floorplan = _load(out_dir / MAP_FILE)
    store = SqliteGraphStore(out_dir / GRAPH_FILE)
    try:
        l2 = run_review(store, target, AnswerStore.in_dir(out_dir), redactions(l0), floorplan)
    finally:
        store.close()
    own = {f.id for f in l0.findings}
    others = [Finding.model_validate(d) for d in report.get("findings", []) if d.get("check_id") != CHECK and d.get("id") not in own]  # the registry check
    hidden = [Finding.model_validate(d) for d in (report.get("hidden_findings") or {}).get("findings", [])]
    l1_not_run = list((report.get("coverage") or {}).get("l1_not_run", []))
    verdict = combined_verdict(l0, l2, others, l1_not_run, pending=sum(1 for i in l2.pending if i.kind != "describe"), hidden=hidden)
    write_pending(out_dir, target, l2.pending, redactions(l0))
    ledger = l2.assumptions
    report["verdict"] = {"status": verdict.status, "text": verdict.text, "counts": verdict.counts, "disputed": verdict.disputed, "did_not_run": verdict.did_not_run}
    report["findings"] = [f.model_dump(mode="json") for f in ordered([*l0.project_findings, *others, *l2.findings])]
    report["suppressed"] = [{"finding": f.model_dump(mode="json"), "prevented_by": quote} for f, quote in l2.suppressed]
    report["assumptions"] = ({"summary": ledger.summary(), "areas": dict(sorted(ledger.areas.items())), "claims": [c.as_json() for c in ledger.claims]}
                             if ledger is not None else None)  # fmt: skip
    report["coverage"] = {**(report.get("coverage") or {}), "stages_not_run": [*l1_not_run, *l2.not_run]}
    report["pending_review"] = {
        "total": len(l2.pending), "by_kind": {k: sum(1 for i in l2.pending if i.kind == k) for k in sorted({i.kind for i in l2.pending})},
        "items": [{"kind": i.kind, "id": i.id, "subject": i.subject, "why": i.why, "file": i.file, "line": i.line} for i in l2.pending[:200]],
    }  # fmt: skip
    write_json(out_dir / REPORT_FILE, report)
    write_sarif(out_dir / SARIF_FILE, l0, l2, others)
    write_page(out_dir, target.name or str(target))
    record_run(out_dir, target, verdict.status, verdict.text, verdict.counts, cache_dir)
    return {"verdict": verdict.text, "counts": verdict.counts, "review": ledger.summary() if ledger is not None else "", "waiting": len(l2.pending)}
