"""What a conversation may read from a finished scan: a fixed set of read-only lookups, never model-written SQL.

Lookups are fixed functions over the scan's files, and results are capped in size. What comes back is
repo content (finding text, file names, node names) and is untrusted: callers fence it as data before a model sees it.
"""

import json
from pathlib import Path
from typing import Any

from vibesecure.report.json_report import REPORT_FILE, SUMMARY_FILE

MAX_FINDINGS = 25
MAX_NODES = 10
MAX_EDGES = 30
FIELD_CAP = 400  # characters kept of any one text field


def _load(out_dir: Path, name: str) -> dict[str, Any]:
    try:
        data = json.loads((out_dir / name).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def _cut(value: object) -> str:
    return str(value or "")[:FIELD_CAP]


def overview(out_dir: Path) -> dict[str, Any]:
    """The verdict, the counts, and the scan's own plain-words summary when it has one."""
    report, summary = _load(out_dir, REPORT_FILE), _load(out_dir, SUMMARY_FILE)
    verdict = report.get("verdict") or {}
    narration = summary.get("narration") or {}
    groups = [
        {"title": _cut(g.get("title")), "severity": g.get("severity"), "count": g.get("count")}
        for g in ((summary.get("facts") or {}).get("groups") or [])[:10]
        if isinstance(g, dict)
    ]
    return {
        "status": verdict.get("status"), "counts": verdict.get("counts"), "did_not_run": verdict.get("did_not_run"),
        "headline": _cut(narration.get("headline")), "groups": groups,
    }  # fmt: skip


def findings(out_dir: Path, severity: str | None = None, query: str | None = None, limit: int = 10) -> list[dict[str, Any]]:
    """Findings from report.json, most severe first, filtered by severity and/or a word in title, message or file."""
    order = ["critical", "high", "medium", "low", "info"]
    q = (query or "").lower()
    rows = [f for f in (_load(out_dir, REPORT_FILE).get("findings") or []) if isinstance(f, dict)]
    rows = [
        f for f in rows
        if (not severity or f.get("severity") == severity)
        and (not q or q in f"{f.get('title')} {'' if f.get('source_tool') == 'gitleaks' else f.get('message')} {(f.get('evidence') or {}).get('file')}".lower())
    ]  # fmt: skip
    rows.sort(key=lambda f: order.index(f["severity"]) if f.get("severity") in order else len(order))
    out = []
    for f in rows[: max(1, min(limit, MAX_FINDINGS))]:
        ev = f.get("evidence") or {}
        out.append({
            "id": f.get("id"), "check": f.get("check_id"), "severity": f.get("severity"), "title": _cut(f.get("title")),
            # a secret scanner's message can quote the secret: its text is never passed on, only where it is
            "message": "" if f.get("source_tool") == "gitleaks" else _cut(f.get("message")), "file": _cut(ev.get("file")), "line": ev.get("start_line"),
        })  # fmt: skip
    return out


def node(out_dir: Path, query: str) -> dict[str, Any]:
    """Parts and files of the map (graph.json) whose id or name contains `query`, each with its first connections."""
    graph = _load(out_dir, "graph.json")
    q = query.strip().lower()
    if not graph or not q:
        return {"nodes": [], "edges": []}
    items = [(f"n:{n.get('id')}", str(n.get("kind") or "part"), str(n.get("label") or ""), str(n.get("summary") or "")) for n in graph.get("nodes") or [] if isinstance(n, dict)]
    items += [(f"f:{f.get('p')}", "file", str(f.get("name") or f.get("p") or ""), str(f.get("d") or "")) for f in graph.get("files") or [] if isinstance(f, dict)]
    hits = [i for i in items if q in i[0].lower() or q in i[2].lower()][:MAX_NODES]
    ids = {i[0] for i in hits}
    edges = [e for e in graph.get("links") or [] if isinstance(e, dict) and (str(e.get("a")) in ids or str(e.get("b")) in ids)][:MAX_EDGES]
    return {
        "nodes": [{"id": _cut(i), "type": t, "name": _cut(n), "description": _cut(d)} for i, t, n, d in hits],
        "edges": [{"from": _cut(e.get("a")), "type": str(e.get("k") or "uses"), "to": _cut(e.get("b"))} for e in edges],
    }
