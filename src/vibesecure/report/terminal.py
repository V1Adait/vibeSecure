"""Terminal output of a scan: the map in a few lines, and the verdict. Functions return text; the CLI prints it.

Plain ASCII, so it reads the same in any terminal.
"""

from typing import Any

from vibesecure.report.verdict import ScanVerdict

MAX_WAYS = 6


def format_map(floorplan: dict[str, Any]) -> str:
    stats = floorplan.get("stats", {})
    lines = [f"\nMap: {stats.get('files', 0)} files, {stats.get('lines', 0):,} lines, {stats.get('routes', 0)} routes, {stats.get('ways_in', 0)} ways in, "
             f"{stats.get('imports', 0)} imports between files, {stats.get('requests', 0)} requests matched to routes, {stats.get('packages', 0)} packages"]  # fmt: skip
    ops = stats.get("operations") or {}
    if ops:
        lines.append("  dangerous or notable calls: " + ", ".join(f"{n} {op.replace('_', ' ')}" for op, n in sorted(ops.items(), key=lambda kv: (-kv[1], kv[0]))[:8]))
    flows = floorplan.get("flows") or []
    for flow in flows[:MAX_WAYS]:
        lines.append(f"  flow: {flow['title']}")
    if len(flows) > MAX_WAYS:
        lines.append(f"  ... and {len(flows) - MAX_WAYS} more flows (open the graph page)")
    return "\n".join(lines)


def format_verdict(verdict: ScanVerdict, outputs: list[str]) -> str:
    lines = [f"\nVerdict: {verdict.text}"]
    lines += [f"  did not run: {d}" for d in verdict.did_not_run[:8]]
    if outputs:
        lines.append(f"  written: {', '.join(outputs)}")
    return "\n".join(lines)
