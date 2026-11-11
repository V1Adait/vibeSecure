"""The map of a repo: parts inside parts, what connects them, the ways in, and the flows.

The idea is floorplan's (https://github.com/haydenschmitty/floorplan, MIT, Copyright (c) 2026 Hayden
Smith): draw the codebase as a few named parts, each holding smaller parts down to files, joined by
the imports and HTTP calls between them, with a handful of flows that show how a request travels.
Floorplan asks an agent to choose the parts and write the flows. Here both come from code, so the
map is the same on every scan and needs no model:

- parts are the folders (a chain of folders holding nothing but one folder is one part), down to
  the files; names come from the paths. A coding agent may add readable names and one-line
  descriptions later (a `describe` answer); the map is complete without them.
- connections are counted from the file -> file imports (l1/localimports.py), the request -> route
  matches (l1/httpcalls.py) and the packages each file imports.
- ways in are the files that serve routes, run as a script, are named as a command by a manifest,
  or are a CI workflow.
- a flow starts at a way in and follows imports to the nearest file that does something dangerous
  (runs a command, executes code, writes files, calls a model...): the route a reader should walk.

Nothing here follows a call through a value, so a flow is a reading order, not a proof.
"""

import json
import re
import tomllib
from collections import Counter, defaultdict, deque
from pathlib import Path, PurePosixPath
from typing import Any

from vibesecure.l1.components import Component, component_of, ordered_roots
from vibesecure.l1.config import ConfigIngest
from vibesecure.l1.endpoints import EndpointDef
from vibesecure.l1.filefacts import FileFacts
from vibesecure.l1.httpcalls import CallMatch
from vibesecure.l1.inventory import Inventory, is_test_path
from vibesecure.l1.operations import DANGEROUS, MODEL_OPS, OperationGraph

MAP_FORMAT = "vibesecure.map/1"
MAX_FLOWS = 8
MAX_FLOW_DEPTH = 6
MAX_PACKAGES = 60
MAX_HOSTS = 30
MAX_NAMES = 8
ROOT = "dir:."
# How much a reader should care that a file does this: used to pick where a flow ends and which areas come first.
OP_WEIGHT = {
    "shell": 6, "code_exec": 6, "deserialize": 5, "db_write": 4, "file_write": 3, "agent_run": 3, "llm_call": 3, "mcp_client": 3,
    "vector_write": 3, "queue": 2, "http_request": 2, "db_read": 2, "vector_query": 2, "file_read": 1, "secret_read": 1,
}  # fmt: skip
OP_WORDS = {
    "shell": "runs commands", "code_exec": "executes code", "deserialize": "loads objects from data", "db_write": "writes to a database",
    "db_read": "reads a database", "file_write": "writes files", "file_read": "reads files", "llm_call": "calls a model", "agent_run": "runs an agent",
    "mcp_client": "calls MCP tools", "vector_write": "writes to a vector store", "vector_query": "searches a vector store", "queue": "sends to a queue",
    "http_request": "sends requests", "secret_read": "reads secrets",
}  # fmt: skip
_TARGET = re.compile(r"^\s*([\w.]+)\s*(?::\s*([\w.]+))?")


def dir_id(path: str) -> str:
    return f"dir:{path}"


def _read(root: Path, rel: str) -> str:
    try:
        return (root / rel).read_text(encoding="utf-8", errors="replace")[:1_000_000]
    except OSError:
        return ""


def command_files(root: Path, files: list[str]) -> dict[str, str]:
    """File -> the command a manifest names it as (`[project.scripts]`, `[tool.poetry.scripts]`, `bin` in package.json)."""
    by_tail: dict[str, list[str]] = defaultdict(list)
    for rel in files:
        if rel.endswith(".py"):
            parts = list(PurePosixPath(rel).with_suffix("").parts)
            if parts[-1] == "__init__":
                parts.pop()
            for i in range(len(parts)):
                by_tail[".".join(parts[i:])].append(rel)
    file_set = set(files)
    out: dict[str, str] = {}
    for rel in files:
        name = PurePosixPath(rel).name
        if name == "pyproject.toml":
            try:
                data = tomllib.loads(_read(root, rel))
            except tomllib.TOMLDecodeError:
                continue
            project: dict[str, Any] = data["project"] if isinstance(data.get("project"), dict) else {}
            tool: dict[str, Any] = data["tool"] if isinstance(data.get("tool"), dict) else {}
            poetry: dict[str, Any] = tool["poetry"] if isinstance(tool.get("poetry"), dict) else {}
            for scripts in (project.get("scripts"), project.get("gui-scripts"), poetry.get("scripts")):
                for command, target in (scripts.items() if isinstance(scripts, dict) else ()):
                    m = _TARGET.match(str(target))
                    hits = sorted(by_tail.get(m.group(1), []), key=len) if m else []
                    if hits:
                        out.setdefault(hits[0], str(command))
        elif name == "package.json":
            try:
                data = json.loads(_read(root, rel))
            except ValueError:
                continue
            bin_field = data.get("bin") if isinstance(data, dict) else None
            paths = {str(data.get("name") or ""): bin_field} if isinstance(bin_field, str) else (bin_field if isinstance(bin_field, dict) else {})
            for command, path in paths.items():
                target = (PurePosixPath(rel).parent / str(path).removeprefix("./")).as_posix().removeprefix("./")
                if target in file_set:
                    out.setdefault(target, str(command))
    return out


def _phrase(ops: dict[str, int]) -> str:
    words = [OP_WORDS[o] for o in sorted(ops, key=lambda o: (-OP_WEIGHT.get(o, 0), o)) if o in OP_WORDS]
    return ", ".join(words[:4])


class _Tree:
    """Folders and files as parts. A folder that holds only one folder is merged into it."""

    def __init__(self, files: list[str]) -> None:
        self.children: dict[str, set[str]] = defaultdict(set)  # folder path -> child folder paths and file paths
        self.files = set(files)
        for rel in files:
            parts = PurePosixPath(rel).parts
            parent = "."
            for i in range(len(parts) - 1):
                folder = "/".join(parts[: i + 1])
                self.children[parent].add(folder)
                parent = folder
            self.children[parent].add(rel)

    def _collapse(self, folder: str) -> str:
        """The deepest folder reached by following single-folder chains from `folder`."""
        while True:
            kids = self.children.get(folder, set())
            if len(kids) == 1 and next(iter(kids)) not in self.files:
                folder = next(iter(kids))
                continue
            return folder

    def walk(self) -> list[tuple[str, str, str, bool]]:
        """(id, parent id, path, is a file), parents before children, in path order."""
        out: list[tuple[str, str, str, bool]] = []
        top = self._collapse(".")
        queue: deque[tuple[str, str]] = deque([(top, "")])
        while queue:
            folder, parent = queue.popleft()
            node = ROOT if parent == "" else dir_id(folder)
            out.append((node, parent, folder, False))
            for kid in sorted(self.children.get(folder, ())):
                if kid in self.files:
                    out.append((kid, node, kid, True))
                else:
                    queue.append((self._collapse(kid), node))
        return out


def build_floorplan(
    name: str,
    facts: dict[str, FileFacts],
    inventory: Inventory,
    local_edges: dict[tuple[str, str], int],
    endpoints: list[EndpointDef],
    operations: OperationGraph,
    matches: list[CallMatch],
    components: list[Component],
    config: ConfigIngest,
    commands: dict[str, str],
) -> dict[str, Any]:
    roots = ordered_roots(components)
    kinds = {c.root: c.kind for c in components}
    routes_by_file: dict[str, list[str]] = defaultdict(list)
    for ep in endpoints:
        routes_by_file[ep.file].append(f"{ep.method} {(ep.mounted_at or '') + ep.path}")
    ops_by_file: dict[str, Counter[str]] = defaultdict(Counter)
    op_sites: dict[str, list[tuple[int, str, str]]] = defaultdict(list)  # file -> (line, operation, name)
    for node in operations.nodes:
        op = str(node.attrs.get("operation"))
        if op in DANGEROUS or op in MODEL_OPS:
            ops_by_file[node.evidence.file][op] += 1
            op_sites[node.evidence.file].append((node.evidence.start_line, op, node.name))
    workflows = {w.file: w for w in config.workflows}
    containers = {c.file for c in config.containers} | {s.file for s in config.services}
    other = {m.file for m in config.mcp_servers} | {h.file for h in config.harness}
    shown = sorted(set(facts) | set(workflows) | containers | other)

    # ---- the files
    file_rows: dict[str, dict[str, Any]] = {}
    for rel in shown:
        ff = facts.get(rel)
        entry: list[str] = []
        if routes_by_file.get(rel):
            entry.append("routes")
        if rel in commands:
            entry.append(f"command `{commands[rel]}`")
        elif ff is not None and ff.runs_as_script and not is_test_path(rel):
            entry.append("script")
        if rel in workflows:
            entry.append("CI workflow")
        top_level = [d.symbol for d in ff.definitions if "." not in d.symbol] if ff is not None else []
        ops = dict(sorted(ops_by_file.get(rel, {}).items()))
        role = "CI workflow" if rel in workflows else "container" if rel in containers else "agent or MCP config" if rel in other else ""
        does = _phrase(ops)
        summary = role or (f"defines {', '.join(top_level[:4])}{'...' if len(top_level) > 4 else ''}" if top_level else "")
        if does:
            summary = f"{summary}; {does}" if summary else does
        file_rows[rel] = {
            "id": rel, "kind": "file", "label": PurePosixPath(rel).name, "path": rel, "lines": ff.lines if ff is not None else 0,
            "language": ff.language if ff is not None else "config", "test": is_test_path(rel), "component": kinds.get(component_of(rel, roots), "app"),
            "defines": top_level[:MAX_NAMES], "routes": sorted(routes_by_file.get(rel, []))[:20], "operations": ops, "entry": entry, "summary": summary,
        }  # fmt: skip

    # ---- the parts: folders over the files
    parts: list[dict[str, Any]] = []
    index: dict[str, dict[str, Any]] = {}
    for part_id, parent, path, is_file in _Tree(shown).walk():
        if is_file:
            row = {**file_rows[path], "parent": parent}
        else:
            above = index[parent]["path"] if parent else "."
            label = name if part_id == ROOT else path[len(above) + 1:] if above != "." and path.startswith(above + "/") else path
            row = {"id": part_id, "kind": "folder", "label": label, "path": path, "parent": parent, "files": 0, "lines": 0, "routes": 0, "operations": {}, "entry": 0,
                   "test": is_test_path(path + "/x") if path != "." else False, "summary": ""}  # fmt: skip
        parts.append(row)
        index[part_id] = row
    for row in reversed(parts):  # children come after their parent, so totals roll up in one pass
        if row["kind"] == "file":
            totals = {"files": 1, "lines": row["lines"], "routes": len(row["routes"]), "entry": 1 if row["entry"] else 0, "operations": row["operations"]}
        else:
            totals = {k: row[k] for k in ("files", "lines", "routes", "entry", "operations")}
            does = _phrase(row["operations"])
            row["summary"] = (f"{row['files']} file{'s' if row['files'] != 1 else ''}, {row['lines']:,} lines"
                              + (f"; serves {row['routes']} route{'s' if row['routes'] != 1 else ''}" if row["routes"] else "") + (f"; {does}" if does else ""))  # fmt: skip
        holder = index.get(row["parent"])
        if holder is not None:
            for key in ("files", "lines", "routes", "entry"):
                holder[key] += totals[key]
            merged = Counter(holder["operations"])
            merged.update(totals["operations"])
            holder["operations"] = dict(sorted(merged.items()))

    # ---- what connects the files
    edges: list[dict[str, Any]] = [{"source": s, "target": t, "kind": "imports", "weight": n} for (s, t), n in sorted(local_edges.items()) if s in file_rows and t in file_rows]
    for m in sorted(matches, key=lambda m: (m.source, m.target, m.method, m.path)):
        if m.source in file_rows and m.target in file_rows:
            edges.append({"source": m.source, "target": m.target, "kind": "request", "weight": 1, "label": f"{m.method} {m.path}"})
    importers: dict[str, set[str]] = defaultdict(set)
    for r in inventory.imports:
        if r.origin == "third_party" and r.package and r.ecosystem and r.imp.file in file_rows:
            importers[f"pkg:{r.ecosystem}/{r.package}"].add(r.imp.file)
    display = {f"pkg:{p.ecosystem}/{p.name}": p.display for p in inventory.packages}
    externals: list[dict[str, Any]] = []
    for pid, users in sorted(importers.items(), key=lambda kv: (-len(kv[1]), kv[0]))[:MAX_PACKAGES]:
        externals.append({"id": pid, "kind": "package", "label": display.get(pid, pid.split("/", 1)[-1]), "files": len(users)})
        edges += [{"source": f, "target": pid, "kind": "uses", "weight": 1} for f in sorted(users)]
    hosts: dict[str, set[str]] = defaultdict(set)
    for rel, ff in facts.items():
        if not is_test_path(rel):
            for host in ff.hosts:
                hosts[host].add(rel)
    for host, users in sorted(hosts.items(), key=lambda kv: (-len(kv[1]), kv[0]))[:MAX_HOSTS]:
        externals.append({"id": f"host:{host}", "kind": "host", "label": host, "files": len(users)})
        edges += [{"source": f, "target": f"host:{host}", "kind": "calls", "weight": 1} for f in sorted(users)]

    flows = _flows(file_rows, local_edges, matches, op_sites, commands)
    return {
        "format": MAP_FORMAT, "name": name, "root": parts[0]["id"] if parts else ROOT,
        "stats": {"files": len(file_rows), "lines": sum(r["lines"] for r in file_rows.values()), "routes": len(endpoints),
                  "ways_in": sum(1 for r in file_rows.values() if r["entry"]), "imports": len(local_edges), "requests": len(matches),
                  "packages": len(importers), "operations": dict(sorted(Counter(o for c in ops_by_file.values() for o in c.elements()).items()))},
        "parts": parts, "externals": externals, "edges": edges, "flows": flows,
    }  # fmt: skip


def _flows(files: dict[str, dict[str, Any]], local_edges: dict[tuple[str, str], int], matches: list[CallMatch],
           op_sites: dict[str, list[tuple[int, str, str]]], commands: dict[str, str]) -> list[dict[str, Any]]:  # fmt: skip
    """From each way in, the shortest chain of imports (and request -> route links) to the file whose code does the
    most dangerous thing in reach. The strongest few, one per ending file."""
    out_edges: dict[str, list[tuple[str, str]]] = defaultdict(list)
    for (source, target), _ in sorted(local_edges.items()):
        out_edges[source].append((target, "imports"))
    for m in sorted(matches, key=lambda m: (m.source, m.target, m.path)):
        out_edges[m.source].append((m.target, f"requests {m.method} {m.path}"))

    def weight(file: str) -> int:
        return max((OP_WEIGHT.get(op, 0) for _, op, _ in op_sites.get(file, [])), default=0)

    found: list[tuple[int, int, str, list[tuple[str, str]]]] = []  # (-weight, steps, entry, [(file, how it was reached)])
    for entry in sorted(f for f, row in files.items() if row["entry"] and not row["test"] and "CI workflow" not in row["entry"]):
        parent: dict[str, tuple[str, str]] = {}
        depth = {entry: 0}
        queue = deque([entry])
        best: tuple[int, int, str] | None = None
        while queue:
            cur = queue.popleft()
            w = weight(cur)
            if w and not files[cur]["test"] and (best is None or (-w, depth[cur], cur) < best):
                best = (-w, depth[cur], cur)
            if depth[cur] >= MAX_FLOW_DEPTH:
                continue
            for nxt, how in out_edges.get(cur, ()):
                if nxt not in depth and nxt in files:
                    depth[nxt] = depth[cur] + 1
                    parent[nxt] = (cur, how)
                    queue.append(nxt)
        if best is None:
            continue
        chain: list[tuple[str, str]] = []
        cur = best[2]
        while cur != entry:
            prev, how = parent[cur]
            chain.append((cur, how))
            cur = prev
        chain.append((entry, ""))
        found.append((best[0], best[1], entry, list(reversed(chain))))
    flows: list[dict[str, Any]] = []
    used_ends: set[str] = set()
    # the product first (not the docs site or the examples), chains over single files, then the most dangerous ending
    for neg, _, entry, chain in sorted(found, key=lambda f: (files[f[2]]["component"] in ("docs", "example", "test"), len(f[3]) == 1, f[0], f[1], f[2])):
        end = chain[-1][0]
        if end in used_ends:
            continue
        used_ends.add(end)
        line, op, call = max(op_sites[end], key=lambda s: (OP_WEIGHT.get(s[1], 0), -s[0]))
        row = files[entry]
        way_in = f"the command `{commands[entry]}`" if entry in commands else f"{row['routes'][0]}" if row["routes"] else f"running {row['label']}"
        steps = []
        for i, (file, how) in enumerate(chain):
            if i == 0:
                note = f"Way in: {way_in}" + (f" (and {len(row['routes']) - 1} more routes)" if len(row["routes"]) > 1 else "") + "."
            else:
                note = f"{files[chain[i - 1][0]]['label']} {how if how != 'imports' else 'imports this file'}."
            if i == len(chain) - 1:
                note += f" Here the code {OP_WORDS.get(op, op)}: {call} at line {line}."
            steps.append({"node": file, "note": note})
        flows.append({"id": f"flow:{entry}->{end}", "title": f"{way_in[:60]} to code that {OP_WORDS.get(op, op)}", "weight": -neg,
                      "summary": f"{len(chain)} file{'s' if len(chain) != 1 else ''} from {row['label']} to {files[end]['label']}, where the code {OP_WORDS.get(op, op)}.", "steps": steps})  # fmt: skip
        if len(flows) >= MAX_FLOWS:
            break
    return flows


__all__ = ["MAP_FORMAT", "OP_WEIGHT", "OP_WORDS", "ROOT", "build_floorplan", "command_files", "dir_id"]
