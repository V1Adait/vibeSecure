"""The map of a scan for the app's graph view: a bounded slice of graph.db as nodes and edges a browser can draw.

graph.db can hold thousands of nodes and tens of thousands of edges, far more than a person can read, so this keeps the
ones that matter and says how many it left out. Always kept: nodes with a medium-or-worse finding (low ones, which repeat per call, only if there is room) and the security-relevant kinds (agents,
tools, credentials, inputs, approval gates, packages ...). The rest are filled in by kind and how connected they are, up to
a cap. graph.db is opened read-only with fixed queries. Everything in the result is repo content (names, file paths), so the
page must show it as text only.
"""

import sqlite3
from pathlib import Path
from typing import Any

import networkx as nx

MAX_NODES = 1_500
MAX_EDGES = 4_500
MIN_GROUP = 8  # a connected group smaller than this is not drawn: it would float apart from the rest
LABEL_CAP = 60
TITLES_PER_NODE = 3
SEVERITY_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}

# Kinds that are always kept: they are what a security reader looks for.
ALWAYS = {
    "Agent", "Tool", "Credential", "Source", "RuntimeInput", "SharedState", "ApprovalGate", "ControlLoop", "Component",
    "DeployTarget", "CIWorkflow", "LogSink", "Package",
}  # fmt: skip
# After those, in this order, most connected first.
FILL_ORDER = ["Module", "LLMCall", "Class", "ModelConfig", "Prompt", "Operation", "Function"]
# How many of each kind the fill may add (the always-kept ones and those with findings are not counted). A project with hundreds
# of model calls would otherwise draw as one solid ball; the type counts in the legend still show the real numbers.
FILL_CAPS = {"Module": 450, "LLMCall": 110, "Class": 120, "ModelConfig": 40, "Prompt": 40, "Operation": 60, "Function": 90}
# Edge kinds, most telling first; the bulk kind (reads_from) fills what is left.
EDGE_ORDER = ["passes_untrusted_to", "guarded_by", "egresses_to", "delegates_to", "writes_to", "spawns", "reads_input", "imports", "invokes", "reads_from"]


def _label(name: str, node_id: str, kind: str) -> str:
    text = " ".join(str(name or node_id).split())
    if kind == "Module" and "/" in text:
        text = text.rsplit("/", 1)[1]  # the file name; the full path is in the node's id
    if kind == "Prompt":
        text = "prompt in " + node_id.split("::", 1)[0].rsplit("/", 1)[-1]  # the prompt's own text can be a page long
    return text[:LABEL_CAP]


def build_map(db_file: Path, max_nodes: int = MAX_NODES, max_edges: int = MAX_EDGES, min_group: int = MIN_GROUP) -> dict[str, Any]:
    con = sqlite3.connect(f"{db_file.as_uri()}?mode=ro", uri=True)
    try:
        type_counts = dict(con.execute("SELECT type, count(*) FROM nodes GROUP BY type ORDER BY 2 DESC").fetchall())
        total_nodes = sum(type_counts.values())
        total_edges = con.execute("SELECT count(*) FROM edges").fetchone()[0]

        found: dict[str, list[tuple[str, str]]] = {}
        for node_id, severity, title in con.execute(
            "SELECT nf.node_id, json_extract(f.data, '$.severity'), json_extract(f.data, '$.title') FROM node_findings nf JOIN findings f ON f.id = nf.finding_id"
        ):
            found.setdefault(node_id, []).append((str(severity), str(title or "")))

        degree: dict[str, int] = {}
        for column in ("source", "target"):
            for node_id, n in con.execute(f"SELECT {column}, count(*) FROM edges GROUP BY {column}"):  # noqa: S608 (a fixed column name)
                degree[node_id] = degree.get(node_id, 0) + n

        rows = {r[0]: r for r in con.execute("SELECT id, type, name FROM nodes")}
        chosen: dict[str, tuple[str, str, str]] = {}
        for node_id, row in rows.items():
            if any(SEVERITY_RANK.get(sev, 9) <= 2 for sev, _ in found.get(node_id, [])) or row[1] in ALWAYS:  # medium or worse
                chosen[node_id] = row
        fill_rank = {k: i for i, k in enumerate(FILL_ORDER)}
        rest = sorted((r for i, r in rows.items() if i not in chosen), key=lambda r: (fill_rank.get(r[1], len(FILL_ORDER)), -degree.get(r[0], 0)))
        added: dict[str, int] = {}
        for row in rest:
            if len(chosen) >= max_nodes:
                break
            if added.get(row[1], 0) >= FILL_CAPS.get(row[1], 40):
                continue
            added[row[1]] = added.get(row[1], 0) + 1
            chosen[row[0]] = row
        if len(chosen) > max_nodes:  # the always-kept kinds alone are over the cap: keep those with findings, then the most connected
            keep = sorted(chosen.values(), key=lambda r: (r[0] not in found, -degree.get(r[0], 0)))[:max_nodes]
            chosen = {r[0]: r for r in keep}

        nodes = []
        for node_id, kind, name in chosen.values():
            finds = sorted(found.get(node_id, []), key=lambda f: SEVERITY_RANK.get(f[0], 9))
            nodes.append({
                "id": node_id, "type": kind, "label": _label(name, node_id, kind),
                "group": node_id.split("::", 1)[0] if "::" in node_id else "", "degree": degree.get(node_id, 0),
                "severity": finds[0][0] if finds else "", "findings": len(finds),
                "titles": [t[:LABEL_CAP * 2] for _, t in finds[:TITLES_PER_NODE]],
            })  # fmt: skip

        edge_rank = {k: i for i, k in enumerate(EDGE_ORDER)}
        edges: list[dict[str, str]] = []
        for source, target, kind in sorted(
            (e for e in con.execute("SELECT source, target, type FROM edges") if e[0] in chosen and e[1] in chosen),
            key=lambda e: edge_rank.get(e[2], len(EDGE_ORDER)),
        )[:max_edges]:
            edges.append({"s": source, "t": target, "type": kind})
    finally:
        con.close()

    # A file's members hang from its module node, so a file shows as one cluster.
    module_of = {n["group"]: n["id"] for n in nodes if n["type"] == "Module" and n["group"]}
    member_edges = [{"s": module_of[n["group"]], "t": n["id"], "type": "in"} for n in nodes if n["group"] in module_of and module_of[n["group"]] != n["id"]]
    # Nothing may float on its own: a node needs a link to something shown, and a connected group of fewer than `min_group`
    # nodes (a lone module and its package, say) is left out. Its findings are all still in the report.
    graph = nx.Graph()
    graph.add_edges_from((e["s"], e["t"]) for e in edges + member_edges)
    attached: set[str] = set()
    for part in nx.connected_components(graph):
        if len(part) >= min_group:
            attached |= part
    nodes = [n for n in nodes if n["id"] in attached]
    edges = [e for e in edges if e["s"] in attached and e["t"] in attached]
    member_edges = [e for e in member_edges if e["s"] in attached and e["t"] in attached]
    return {
        "nodes": nodes, "edges": edges, "members": member_edges, "type_counts": type_counts,
        "totals": {"nodes": total_nodes, "edges": total_edges, "shown_nodes": len(nodes), "shown_edges": len(edges)},
    }  # fmt: skip
