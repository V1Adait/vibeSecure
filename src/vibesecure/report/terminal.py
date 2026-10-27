"""Terminal output for the security view (the `vibesecure graph` command) and the scan's verdict.

Functions here return text; the CLI prints it. Plain ASCII, so it reads the same in any terminal.
"""

from vibesecure.graph.view import SecurityView, ViewEdge, ViewNode
from vibesecure.report.verdict import ScanVerdict

SECTIONS = (
    ("entry", "Entry points"), ("guard", "Guards"), ("input", "Untrusted inputs"), ("ai", "AI and agents"),
    ("sink", "Risky operations"), ("data", "Data"), ("secret", "Secrets"), ("infra", "Infrastructure"),
    ("dependency", "Vulnerable dependencies"), ("other", "Other"),
)  # fmt: skip
KINDS = tuple(k for k, _ in SECTIONS)
# The order edges are listed under a node: what protects it, what it lets in, then what it does.
EDGE_ORDER = ("guarded_by", "passes_untrusted_to", "reaches", "delegates_to", "invokes", "reads_from", "writes_to", "persists_to")
MAX_EDGES_SHOWN = 6


def _where(n: ViewNode) -> str:
    if n.members > 1:
        return f"{n.attrs.get('files', '?')} file(s)"
    return f"{n.file}:{n.line}" if n.file else ""


def _flags(n: ViewNode) -> str:
    if not n.findings:
        return ""
    checks = sorted({f.check_id for f in n.findings})
    more = f" +{len(checks) - 2}" if len(checks) > 2 else ""
    total = sum(n.finding_counts.values())
    return f"  [{n.worst.value if n.worst else '?'}] {total} finding(s): {', '.join(checks[:2])}{more}"


def _edge(e: ViewEdge, labels: dict[str, str], outgoing: bool = True) -> str:
    other = labels.get(e.target if outgoing else e.source, e.target if outgoing else e.source)
    extra = []
    if e.type == "reaches":
        extra.append(f"{e.hops} call(s)" + (f" via {' > '.join(e.via)}" if e.via else ""))
    if e.count > 1:
        extra.append(f"{e.count} links")
    arrow = f"{e.type} -> {other}" if outgoing else f"{other} -> {e.type}"
    return arrow + (f"  ({'; '.join(extra)})" if extra else "")


def _ordered(edges: list[ViewEdge]) -> list[ViewEdge]:
    rank = {t: i for i, t in enumerate(EDGE_ORDER)}
    return sorted(edges, key=lambda e: (rank.get(e.type, len(rank)), e.target))


def format_view(view: SecurityView, kind: str | None = None) -> str:
    labels = {n.id: n.label for n in view.nodes}
    out_edges: dict[str, list[ViewEdge]] = {}
    for e in view.edges:
        out_edges.setdefault(e.source, []).append(e)
    lines = [f"Security view: {len(view.nodes)} nodes, {len(view.edges)} edges "
             f"(the repo map has {view.graph_nodes:,} nodes and {view.graph_edges:,} edges)"]  # fmt: skip
    for k, title in SECTIONS:
        nodes = [n for n in view.nodes if n.kind == k]
        if not nodes or (kind and k != kind):
            continue
        lines.append(f"\n{title.upper()} ({len(nodes)})")
        for n in nodes:
            where = _where(n)
            lines.append(f"  {n.label}" + (f"   {where}" if where else "") + _flags(n))
            edges = _ordered(out_edges.get(n.id, []))
            for e in edges[:MAX_EDGES_SHOWN]:
                lines.append(f"      {_edge(e, labels)}")
            if len(edges) > MAX_EDGES_SHOWN:
                lines.append(f"      ... and {len(edges) - MAX_EDGES_SHOWN} more (vibesecure graph --node to see all)")
    if view.paths and not kind:
        lines.append("\n" + format_paths(view))
    lines += ["", *view.notes]
    return "\n".join(lines)


def format_paths(view: SecurityView) -> str:
    labels = {n.id: n.label for n in view.nodes}
    lines = [f"FINDING PATHS ({len(view.paths)})"]
    for p in view.paths:
        lines.append(f"  [{p.severity.value}] {p.check_id}: " + " -> ".join(labels.get(i, i) for i in p.nodes))
    if not view.paths:
        lines.append("  none: no check over the repo map found anything (or none ran)")
    return "\n".join(lines)


def format_node(view: SecurityView, query: str) -> str:
    """Everything about the node whose id or label matches `query` (case-insensitive)."""
    q = query.lower()
    exact = [n for n in view.nodes if n.id.lower() == q or n.label.lower() == q]
    matches = exact or [n for n in view.nodes if q in n.id.lower() or q in n.label.lower()]
    if not matches:
        return f"No node in the security view matches {query!r}."
    if len(matches) > 1:
        shown = "\n".join(f"  {n.label}   ({n.id})" for n in matches[:20])
        more = f"\n  ... and {len(matches) - 20} more" if len(matches) > 20 else ""
        return f"{len(matches)} nodes match {query!r}; give more of the name or the id:\n{shown}{more}"
    n = matches[0]
    labels = {v.id: v.label for v in view.nodes}
    lines = [n.label, f"  id: {n.id}", f"  kind: {n.kind}   type: {n.type}" + (f"   at: {_where(n)}" if _where(n) else "")]
    if n.members > 1:
        lines.append(f"  a group of {n.members}, for example: {', '.join(n.sample)}")
    for key, value in sorted(n.attrs.items()):
        lines.append(f"  {key}: {value}")
    if n.findings:
        lines.append("  findings:")
        lines += [f"    [{f.severity.value}] {f.check_id} ({f.layer}): {f.title}   {f.id[:12]}" for f in n.findings]
    outgoing = _ordered([e for e in view.edges if e.source == n.id])
    incoming = sorted((e for e in view.edges if e.target == n.id), key=lambda e: (e.type, e.source))
    if outgoing:
        lines.append("  goes to:")
        lines += [f"    {_edge(e, labels)}" for e in outgoing]
    if incoming:
        lines.append("  comes from:")
        lines += [f"    {_edge(e, labels, outgoing=False)}" for e in incoming]
    return "\n".join(lines)


def format_verdict(verdict: ScanVerdict, outputs: list[str]) -> str:
    lines = [f"\nVerdict: {verdict.text}"]
    lines += [f"  did not run: {d}" for d in verdict.did_not_run[:8]]
    if outputs:
        lines.append(f"  written: {', '.join(outputs)}")
    return "\n".join(lines)
