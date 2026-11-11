"""The map as the graph page draws it: the stored map (map.json) with what came after it laid on top.

map.json is the structure the scan drew (l1/floorplan.py) and never changes between reviews. What
does change is added here every time the page is built: the findings on each file and rolled up
onto the parts that hold it, the readable names a coding agent gave the parts (optional), and
where the review of each area stands. So answers show on the map without a new scan.

Everything in the result is repository content (names, paths, finding titles): the page shows it as
text only.
"""

import json
from collections import Counter
from pathlib import Path
from typing import Any

from vibesecure.l1.answers import AnswerStore

MAP_FILE = "map.json"
REPORT_FILE = "report.json"
SEVERITIES = ("critical", "high", "medium", "low", "info")
MAX_FINDINGS = 2_000
TITLE_CAP = 160


def _load(path: Path) -> dict[str, Any]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def compose(floorplan: dict[str, Any], findings: list[dict[str, Any]], descriptions: dict[str, tuple[str, str]] | None = None,
            review: dict[str, Any] | None = None) -> dict[str, Any]:  # fmt: skip
    """`findings`: finding records as report.json holds them. `descriptions`: part id -> (name, summary)."""
    parts = [dict(p) for p in floorplan.get("parts", [])]
    by_id = {p["id"]: p for p in parts}
    by_path = {p["path"]: p for p in parts if p["kind"] == "file"}
    rows: list[dict[str, Any]] = []
    order = {s: i for i, s in enumerate(SEVERITIES)}
    for f in sorted(findings, key=lambda f: (order.get(str(f.get("severity")), 9), str((f.get("evidence") or {}).get("file")), str(f.get("id")))):
        ev = f.get("evidence") or {}
        file, severity = str(ev.get("file", "")), str(f.get("severity", "info"))
        part = by_path.get(file)
        node = part
        while node is not None:  # the file and every part that holds it
            node.setdefault("findings", Counter())[severity] += 1
            node = by_id.get(node.get("parent", ""))
        if len(rows) < MAX_FINDINGS:
            rows.append({
                "id": f.get("id"), "severity": severity, "title": " ".join(str(f.get("title", "")).split())[:TITLE_CAP], "file": file,
                "line": ev.get("start_line"), "check": f.get("check_id"), "tool": f.get("source_tool"), "on_map": part is not None,
            })  # fmt: skip
    for p in parts:
        counts = p.get("findings")
        p["findings"] = {s: counts[s] for s in SEVERITIES if counts and counts[s]}
        p["worst"] = next((s for s in SEVERITIES if p["findings"].get(s)), "")
        described = (descriptions or {}).get(p["id"])
        if described is not None:  # a name from a coding agent: shown beside the path, which stays
            p["name"], p["said"] = described
    return {
        "format": "vibesecure.map-view/1", "name": floorplan.get("name", ""), "root": floorplan.get("root", ""), "stats": floorplan.get("stats", {}),
        "parts": parts, "externals": floorplan.get("externals", []), "edges": floorplan.get("edges", []), "flows": floorplan.get("flows", []),
        "findings": rows, "findings_total": len(findings), "counts": {s: n for s in SEVERITIES if (n := sum(1 for f in findings if f.get("severity") == s))},
        "review": review or {},
    }  # fmt: skip


def load_view(out_dir: Path) -> dict[str, Any] | None:
    """The map view of a finished scan, from the files in its folder; None when the folder holds no map."""
    floorplan = _load(out_dir / MAP_FILE)
    if not floorplan.get("parts"):
        return None
    report = _load(out_dir / REPORT_FILE)
    described = {k: (d.name, d.summary) for k, d in AnswerStore.in_dir(out_dir).descriptions().items()}
    assumptions: dict[str, Any] = report.get("assumptions") or {}
    areas: dict[str, Any] = assumptions["areas"] if isinstance(assumptions.get("areas"), dict) else {}
    review = {
        "summary": assumptions.get("summary", ""), "verdict": (report.get("verdict") or {}).get("text", ""),
        "areas": [{"id": a, "state": s, "kind": a.split(":", 1)[0], "file": a.split(":", 1)[1] if ":" in a else ""} for a, s in sorted(areas.items())],
        "claims": [c for c in (assumptions.get("claims") or []) if isinstance(c, dict)][:200],
    }  # fmt: skip
    return compose(floorplan, [f for f in report.get("findings", []) if isinstance(f, dict)], described, review)


__all__ = ["MAP_FILE", "compose", "load_view"]
