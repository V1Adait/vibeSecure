"""The map of a scan for the app's graph view: a bounded slice of graph.db as nodes and edges a browser can draw.

graph.db can hold thousands of nodes and tens of thousands of edges, far more than a person can read, so this keeps the
ones that matter and says how many it left out. Always kept: nodes with a medium-or-worse finding (low ones, which repeat per call, only if there is room) and the security-relevant kinds (agents,
tools, credentials, inputs, approval gates, packages ...). The rest are filled in by kind and how connected they are, up to
a cap. graph.db is opened read-only with fixed queries. Everything in the result is repo content (names, file paths), so the
page must show it as text only.
"""

import json
import re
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


# What the focused view is about: the places a model, a tool or a gate acts, and the untrusted paths that reach them.
FOCUS_KINDS = {"Agent", "Tool", "ApprovalGate", "ControlLoop", "SharedState", "Credential", "DeployTarget", "Source", "RuntimeInput"}
FOCUS_EDGES = {"passes_untrusted_to", "guarded_by", "delegates_to", "egresses_to", "writes_to", "reads_input"}
FOCUS_MIN_GROUP = 3
# Documentation-site and front-end code is not what a security reader of an AI app is after. Dropped from both views unless it
# carries a medium-or-worse finding; the count of what was dropped is reported.
DOC_DIRS = {"docs", "docs-site", "docs_src", "documentation", "website", "site", "www"}
FRONTEND_NPM = re.compile(
    r"^(@types/)?(react|react-dom|next|vue|svelte|preact|solid-js)$|^@(radix-ui|tailwindcss|mdx-js|fortawesome|types/mdx)(/|$)"
    r"|tailwind|postcss|autoprefixer|mermaid|katex|mdx|fumadocs|lucide|shiki|rehype|remark|framer-motion|^react-|-react$|eslint|prettier"
)


def _is_docs_or_frontend(node_id: str, kind: str, name: str) -> bool:
    if kind == "Package":
        return node_id.startswith("pkg:npm/") and bool(FRONTEND_NPM.search(str(name or node_id).lower()))
    parts = node_id.split("::", 1)[0].lower().replace("\\", "/").split("/")
    return bool(DOC_DIRS.intersection(parts[:-1]))


def _label(name: str, node_id: str, kind: str) -> str:
    text = " ".join(str(name or node_id).split())
    if kind == "Module" and "/" in text:
        text = text.rsplit("/", 1)[1]  # the file name; the full path is in the node's id
    if kind == "Source" and "#llm_call:" in text:
        call = text.split("#llm_call:", 1)[1].split("#", 1)[0]
        text = f"output of {call or 'a model call'} in {text.split('#', 1)[0]}"  # who produced the untrusted text
    if kind == "Prompt":
        text = "prompt in " + node_id.split("::", 1)[0].rsplit("/", 1)[-1]  # the prompt's own text can be a page long
    return text[:LABEL_CAP]


def _focus(rows: dict[str, tuple[str, str, str]], all_edges: list[tuple[str, str, str]]) -> set[str]:
    """Ids for the focused view: tools, gates, agents, untrusted inputs, the nodes the telling edges join (so the model calls on
    an untrusted path or behind a tool), and the function that calls each of those, so a path reads from its entry. Groups under three are dropped."""
    seeds = {i for i, r in rows.items() if r[1] in FOCUS_KINDS}
    for source, target, kind in all_edges:
        if kind in FOCUS_EDGES:
            seeds |= {source, target}
    picked = set(seeds)
    for source, target, kind in all_edges:
        if kind == "invokes" and target in seeds and rows[target][1] in ("Tool", "Agent", "ApprovalGate", "ControlLoop", "LLMCall") and rows[source][1] in ("Function", "Class", "Module", "Operation"):
            picked.add(source)
    graph = nx.Graph()
    graph.add_edges_from((s, t) for s, t, kind in all_edges if s in picked and t in picked and kind != "reads_from")
    return {n for part in nx.connected_components(graph) if len(part) >= FOCUS_MIN_GROUP for n in part}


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

        all_rows = {r[0]: r for r in con.execute("SELECT id, type, name FROM nodes")}
        rows = {
            i: r for i, r in all_rows.items()
            if any(SEVERITY_RANK.get(sev, 9) <= 2 for sev, _ in found.get(i, [])) or not _is_docs_or_frontend(i, r[1], r[2])
        }  # fmt: skip
        left_out = len(all_rows) - len(rows)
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

        all_edges = [e for e in con.execute("SELECT source, target, type FROM edges") if e[0] in rows and e[1] in rows]
        focus = _focus(rows, all_edges)
        for node_id in focus:
            chosen.setdefault(node_id, rows[node_id])

        nodes = []
        for node_id, kind, name in chosen.values():
            finds = sorted(found.get(node_id, []), key=lambda f: SEVERITY_RANK.get(f[0], 9))
            nodes.append({
                "id": node_id, "type": kind, "label": _label(name, node_id, kind),
                "group": node_id.split("::", 1)[0] if "::" in node_id else "", "degree": degree.get(node_id, 0),
                "severity": finds[0][0] if finds else "", "findings": len(finds), "focus": node_id in focus,
                "titles": [t[:LABEL_CAP * 2] for _, t in finds[:TITLES_PER_NODE]],
            })  # fmt: skip

        edge_rank = {k: i for i, k in enumerate(EDGE_ORDER)}
        edges: list[dict[str, str]] = []
        for source, target, kind in sorted(
            (e for e in all_edges if e[0] in chosen and e[1] in chosen),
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
        "totals": {"nodes": total_nodes, "edges": total_edges, "shown_nodes": len(nodes), "shown_edges": len(edges), "left_out": left_out, "focus_nodes": sum(1 for n in nodes if n["focus"])},
    }  # fmt: skip


# One plain sentence per node kind, for the detail card.
KIND_NOTES = {
    "LLMCall": "A call to a language model.",
    "Tool": "Something an agent loop can run on the model's behalf.",
    "ApprovalGate": "A check that runs before a tool or action, to stop or allow it.",
    "Agent": "A loop in which a model decides what to do next.",
    "ControlLoop": "The loop that drives a model and its tools.",
    "Source": "Text that does not come from the developer (model output, a request, a file) and so cannot be trusted.",
    "RuntimeInput": "A value read from the environment when the program runs.",
    "Operation": "A call that reaches outside the program: the network, a file, a process.",
    "SharedState": "Memory or storage that more than one run or user can write to.",
    "Credential": "A secret or key the code reads.",
    "Package": "A library the project depends on.",
    "Function": "A function in the project's code.",
    "Class": "A class in the project's code.",
    "Module": "A source file.",
    "Prompt": "Text sent to a model as instructions.",
    "ModelConfig": "Settings for a model: its name, temperature and so on.",
}
SNIPPET_LINES = 14
SNIPPET_CHARS = 1_400


def _title(kind: str, name: str, attrs: dict[str, Any], node_id: str) -> str:
    symbol = str(attrs.get("symbol") or "")
    if kind == "LLMCall":
        return "Model call: " + (symbol.rsplit(".", 2)[-2] + "." + symbol.rsplit(".", 1)[-1] if symbol.count(".") >= 2 else symbol or name)
    if kind == "Operation":
        return str(attrs.get("operation") or "operation").replace("_", " ").capitalize() + ": " + (symbol or name)
    if kind == "Source":
        return "Untrusted input: " + str(attrs.get("kind") or "source").replace("_", " ")
    if kind == "Tool":
        return "Tool: " + name
    if kind == "ApprovalGate":
        return "Gate: " + name
    if kind == "RuntimeInput":
        return "Environment variable " + name
    return _label(name, node_id, kind)


def _snippet(root: Path | None, file: str, start: int, end: int) -> str:
    """The lines of the scanned file the node came from, as text. Nothing outside the scanned folder is ever read."""
    if root is None or not file or start < 1:
        return ""
    try:
        base = root.resolve()
        path = (base / file).resolve()
        if base not in path.parents or not path.is_file() or path.stat().st_size > 2_000_000:
            return ""
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return ""
    chosen = lines[start - 1 : max(start, min(end, start + SNIPPET_LINES - 1))]
    return "\n".join(chosen)[:SNIPPET_CHARS]


def node_detail(db_file: Path, node_id: str, repo_root: Path | None) -> dict[str, Any] | None:
    """What the detail card shows for one node: a readable title, where it is, the code, what feeds it and what it reaches, and
    its findings. Fixed read-only queries; a snippet is withheld when a secret finding is on the node."""
    con = sqlite3.connect(f"{db_file.as_uri()}?mode=ro", uri=True)
    try:
        row = con.execute("SELECT type, name, data FROM nodes WHERE id = ?", (node_id,)).fetchone()
        if row is None:
            return None
        kind, name, raw = row
        data = json.loads(raw)
        attrs = data.get("attrs") or {}
        evidence = data.get("evidence") or {}
        finds = []
        for severity, title, message, tool in con.execute(
            "SELECT json_extract(f.data, '$.severity'), json_extract(f.data, '$.title'), json_extract(f.data, '$.message'), json_extract(f.data, '$.source_tool') "
            "FROM node_findings nf JOIN findings f ON f.id = nf.finding_id WHERE nf.node_id = ?", (node_id,),
        ):
            finds.append({"severity": str(severity), "title": str(title or "")[:200], "message": "" if tool == "gitleaks" else str(message or "")[:400], "tool": str(tool or "")})
        finds.sort(key=lambda f: SEVERITY_RANK.get(f["severity"], 9))

        def near(sql: str) -> list[dict[str, str]]:
            return [{"label": _label(n, i, k), "type": k, "via": v} for i, k, n, v in con.execute(sql, (node_id,))]

        fed_by = near("SELECT n.id, n.type, n.name, e.type FROM edges e JOIN nodes n ON n.id = e.source WHERE e.target = ? AND e.type != 'reads_from' LIMIT 8")
        reaches = near("SELECT n.id, n.type, n.name, e.type FROM edges e JOIN nodes n ON n.id = e.target WHERE e.source = ? AND e.type != 'reads_from' LIMIT 8")
    finally:
        con.close()
    file = str(evidence.get("file") or "")
    start, end = int(evidence.get("start_line") or 0), int(evidence.get("end_line") or 0)
    secret = any(f["tool"] == "gitleaks" for f in finds)
    return {
        "id": node_id, "type": kind, "title": _title(kind, name, attrs, node_id), "about": KIND_NOTES.get(kind, ""),
        "file": file, "start_line": start, "end_line": end, "found_by": str(evidence.get("extraction_method") or ""),
        "snippet": "" if secret else _snippet(repo_root, file, start, end), "findings": finds, "fed_by": fed_by, "reaches": reaches,
    }  # fmt: skip
