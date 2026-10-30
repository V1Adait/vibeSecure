"""What a conversation may read from a finished scan: a fixed set of read-only lookups, never model-written SQL.

Every query is parameterised, the graph is opened read-only, and results are capped in size. What comes back is
repo content (finding text, file names, node names) and is untrusted: callers fence it as data before a model sees it.
"""

import json
import sqlite3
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
    """Graph nodes whose id or name contains `query`, each with its first edges. Reads graph.db read-only."""
    db_file = out_dir / "graph.db"
    if not db_file.is_file() or not query.strip():
        return {"nodes": [], "edges": []}
    like = "%" + query.strip().replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
    con = sqlite3.connect(f"{db_file.as_uri()}?mode=ro", uri=True)
    try:
        nodes = con.execute(
            "SELECT id, type, name FROM nodes WHERE name LIKE ? ESCAPE '\\' OR id LIKE ? ESCAPE '\\' LIMIT ?", (like, like, MAX_NODES)
        ).fetchall()
        ids = [n[0] for n in nodes]
        marks = ",".join("?" * len(ids))
        edges = (
            con.execute(
                f"SELECT source, type, target FROM edges WHERE source IN ({marks}) OR target IN ({marks}) LIMIT ?",  # noqa: S608 (placeholders only)
                (*ids, *ids, MAX_EDGES),
            ).fetchall()
            if ids
            else []
        )
    except sqlite3.Error:
        return {"nodes": [], "edges": []}
    finally:
        con.close()
    return {
        "nodes": [{"id": _cut(i), "type": t, "name": _cut(n)} for i, t, n in nodes],
        "edges": [{"from": _cut(s), "type": t, "to": _cut(d)} for s, t, d in edges],
    }
