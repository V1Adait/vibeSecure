"""The map as floorplan's graph format, so floorplan's viewer (report/assets/floorplan/, MIT) draws it.

Floorplan's `architecture.json` is written by a model: a few named systems, their summaries, flows. Ours comes from
code: the folders of the repo are the systems (two levels deep), the readable names come from the optional `describe`
answer, the connections are the imports and requests the scan counted, and the flows are the ones the map walked.
The format is floorplan's (https://github.com/haydenschmitty/floorplan, MIT, Copyright (c) 2026 Hayden Smith).

Everything in the result is repository content: the viewer shows it as text only.
"""

import re
from collections import Counter, defaultdict
from typing import Any

SEVERITY = {"critical": "high", "high": "high", "medium": "medium", "low": "low", "info": "low"}
WORDS = {
    "shell": "runs commands", "code_exec": "runs code", "deserialize": "loads objects from data", "db_write": "writes to a database", "db_read": "reads a database",
    "file_write": "writes files", "file_read": "reads files", "llm_call": "calls an AI model", "agent_run": "runs an AI agent", "mcp_client": "calls tools over MCP",
    "vector_write": "writes to a vector store", "vector_query": "searches a vector store", "queue": "sends to a queue", "http_request": "calls other services",
    "secret_read": "reads secrets",
}  # fmt: skip
MAX_EXTERNALS = 12
MAX_ISSUES = 200
MIN_CHILD_FILES = 4  # a second-level folder becomes a system of its own from this many files


def _humanize(text: str) -> str:
    words = re.sub(r"([a-z])([A-Z])", r"\1 \2", re.sub(r"[_\-.]+", " ", text)).strip()
    return words[:1].upper() + words[1:] if words else text


def _slug(text: str) -> str:
    return re.sub(r"[^A-Za-z0-9_.-]", "_", text.replace("/", ".")).strip(".") or "root"


def _does(operations: dict[str, int]) -> str:
    return ", ".join(WORDS[o] for o in sorted(operations, key=lambda o: (-operations[o], o)) if o in WORDS)[:200]


def _kind(path: str, components: Counter[str], routes: int) -> str:
    first = path.split("/")[0].lower()
    if first in ("tests", "test", "__tests__", "spec", "e2e") or components.get("test", 0) > components.total() / 2:
        return "test"
    if first.startswith(".github") or first in ("infra", "deploy", "terraform", "k8s", "docker"):
        return "infra"
    if components.get("docs", 0) > components.total() / 2:
        return "ui"
    if components.get("example", 0) > components.total() / 2 or first in ("examples", "scripts", "tools", "bin"):
        return "script"
    return "service" if routes else "library"


def build_graph(view: dict[str, Any]) -> dict[str, Any]:
    parts = {p["id"]: p for p in view.get("parts", [])}
    root = parts.get(view.get("root", ""))
    name = str(view.get("name") or "This repository")
    children: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for p in parts.values():
        children[p.get("parent", "")].append(p)
    files = [p for p in parts.values() if p["kind"] == "file"]
    stats = view.get("stats", {})

    # ---- systems: the folders one and two levels down (a small second-level folder stays part of its parent)
    nodes: list[dict[str, Any]] = []
    owner: dict[str, str] = {}  # file path -> node id

    def inside(folder: dict[str, Any]) -> list[dict[str, Any]]:
        prefix = folder["path"] + "/"
        return [f for f in files if f["path"].startswith(prefix)]

    def add_node(folder: dict[str, Any], parent: str | None) -> str:
        held = inside(folder)
        langs: Counter[str] = Counter()
        comps: Counter[str] = Counter()
        for f in held:
            langs[str(f.get("language") or "other")] += int(f.get("lines") or 0)
            comps[str(f.get("component") or "app")] += 1
        ops = folder.get("operations") or {}
        nid = _slug(folder["path"])
        base = folder.get("said") or ""
        extra = f"Holds {len(held)} file{'s' if len(held) != 1 else ''}" + (f"; {_does(ops)}" if _does(ops) else "") + "."
        nodes.append({
            "id": nid, "parent": parent, "label": folder.get("name") or _humanize(folder["label"].split("/")[-1]), "kind": _kind(folder["path"], comps, int(folder.get("routes") or 0)),
            "summary": base or extra, "details": "", "tags": [], "paths": [folder["path"]], "packages": [], "hosts": [],
            "stats": {"files": len(held), "loc": sum(int(f.get("lines") or 0) for f in held), "langs": dict(langs), "repos": ["."]},
        })  # fmt: skip
        return nid

    top = [p for p in children.get(root["id"] if root else "", []) if p["kind"] == "folder"]
    for folder in sorted(top, key=lambda p: p["path"]):
        nid = add_node(folder, None)
        for sub in sorted((c for c in children.get(folder["id"], []) if c["kind"] == "folder"), key=lambda p: p["path"]):
            if int(sub.get("files") or 0) >= MIN_CHILD_FILES:
                sid = add_node(sub, nid)
                for f in inside(sub):
                    owner[f["path"]] = sid
        for f in inside(folder):
            owner.setdefault(f["path"], nid)
    loose = [f for f in files if f["path"] not in owner]
    if loose:
        nodes.append({"id": "unassigned", "parent": None, "label": "Other files", "kind": "misc", "summary": "Files that sit at the top of the repository.", "details": "",
                      "tags": [], "paths": [], "packages": [], "hosts": [],
                      "stats": {"files": len(loose), "loc": sum(int(f.get("lines") or 0) for f in loose), "langs": {}, "repos": ["."]}})  # fmt: skip
        for f in loose:
            owner[f["path"]] = "unassigned"

    # ---- outside parts: the packages and hosts the most files use
    used: Counter[str] = Counter()
    for e in view.get("edges", []):
        if e["kind"] in ("uses", "calls"):
            used[e["target"]] += 1
    external_ids: dict[str, str] = {}
    for x in sorted(view.get("externals", []), key=lambda x: (-used[x["id"]], x["id"]))[:MAX_EXTERNALS]:
        if not used[x["id"]]:
            continue
        host = x["kind"] == "host"
        nid = "x-" + _slug(x["label"])
        external_ids[x["id"]] = nid
        nodes.append({
            "id": nid, "parent": None, "label": x["label"], "kind": "external", "summary": "An outside service the code sends requests to." if host else "A package the code imports.",
            "details": "", "tags": [], "paths": [], "packages": [] if host else [x["label"]], "hosts": [x["label"]] if host else [],
            "stats": {"files": 0, "loc": 0, "langs": {}, "repos": []},
        })  # fmt: skip

    # ---- files and routes
    graph_files = []
    routes = []
    for f in sorted(files, key=lambda f: f["path"]):
        graph_files.append({
            "p": f["path"], "n": owner.get(f["path"], "unassigned"), "r": ".", "l": str(f.get("language") or "other"), "loc": int(f.get("lines") or 0),
            "name": f.get("name") or _humanize(re.sub(r"\.[A-Za-z0-9]+$", "", f["label"])), "d": f.get("said") or f.get("summary") or "", "h": "", "sig": "",
        })  # fmt: skip
        for r in f.get("routes") or []:
            method, _, path = str(r).partition(" ")
            routes.append({"f": f["path"], "m": method if method.isupper() else "ANY", "p": path or method, "l": 1, "h": "", "name": str(r), "d": ""})
    known = {f["p"] for f in graph_files}

    # ---- connections
    links: list[dict[str, Any]] = []
    for e in view.get("edges", []):
        if e["source"] not in known:
            continue
        if e["kind"] == "imports" and e["target"] in known:
            links.append({"a": "f:" + e["source"], "b": "f:" + e["target"], "k": "import", "w": int(e.get("weight") or 1), "names": []})
        elif e["kind"] == "request" and e["target"] in known:
            links.append({"a": "f:" + e["source"], "b": "f:" + e["target"], "k": "http", "w": 1, "names": [], "labels": [e.get("label", "")]})
        elif e["kind"] in ("uses", "calls") and e["target"] in external_ids:
            links.append({"a": "f:" + e["source"], "b": "n:" + external_ids[e["target"]], "k": "import" if e["kind"] == "uses" else "http", "w": 1, "names": []})

    # ---- flows
    flows = []
    for fl in view.get("flows", []):
        steps = [{"ref": "f:" + s["node"], "note": s["note"]} for s in fl["steps"] if s["node"] in known]
        if len(steps) >= 2:
            flows.append({"id": _slug(str(fl["id"])), "title": fl["title"], "description": fl.get("summary", ""), "steps": steps})

    # ---- issues: the findings, worst first
    issues = []
    for i, f in enumerate(view.get("findings", [])[:MAX_ISSUES]):
        where = f["file"] + (f":{f['line']}" if f.get("line") else "")
        issues.append({
            "id": f"{f.get('check') or 'issue'}:{i}", "kind": "secret" if f.get("tool") == "gitleaks" else "review" if f.get("check") == "assumption-violated" else "scan",
            "severity": SEVERITY.get(f["severity"], "low"), "title": f["title"], "detail": f"Found by {f.get('tool') or 'the scan'} at {where}.", "items": [],
            "notes": {"f:" + f["file"]: f"line {f['line']}: {f['title']}" if f.get("line") else f["title"]} if f["file"] in known else {},
            "locations": [{"file": f["file"], "line": f.get("line") or 1}], "fix": "",
        })  # fmt: skip
    counts = Counter(i["severity"] for i in issues)

    summary = (root or {}).get("said") or f"{name}: {stats.get('files', len(files)):,} files and {stats.get('lines', 0):,} lines of code."
    return {
        "schema": "floorplan/graph@1",
        "meta": {"rootName": name, "root": "", "audience": "everyone", "agent": "claude", "repos": [{"path": ".", "name": name, "branch": "", "head": "", "remote": ""}],
                 "counts": {"files": len(files), "loc": sum(int(f.get("lines") or 0) for f in files), "unassigned": len(loose)}},
        "project": {"name": name, "summary": summary, "entrypoints": [f["path"] for f in files if f.get("entry")][:8]},
        "nodes": nodes, "files": graph_files, "routes": routes, "links": links, "flows": flows, "tour": [],
        "health": {"summary": {"high": counts["high"], "medium": counts["medium"], "low": counts["low"]}, "issues": issues}, "screens": [],
    }  # fmt: skip


__all__ = ["build_graph"]
