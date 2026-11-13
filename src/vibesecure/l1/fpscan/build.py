"""Floorplan's builder: check an architecture against a scan, give every file to a node, attach the import, HTTP and
outside-service links, and return the graph (graph.json) with a report of errors and warnings.

Ported to Python from floorplan (https://github.com/haydenschmitty/floorplan), scripts/build.mjs:

    MIT License
    Copyright (c) 2026 Hayden Smith

    Permission is hereby granted, free of charge, to any person obtaining a copy of this software and
    associated documentation files (the "Software"), to deal in the Software without restriction,
    including without limitation the rights to use, copy, modify, merge, publish, distribute,
    sublicense, and/or sell copies of the Software, and to permit persons to whom the Software is
    furnished to do so, subject to the following conditions:

    The above copyright notice and this permission notice shall be included in all copies or
    substantial portions of the Software.

    THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT
    NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND
    NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM,
    DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT
    OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.

Not ported here: the health and screens hooks (health is a later step, screens are not wanted), the blueprint
mode (plan.json), health dismissals, the HTML page (the report's viewer already does that), the query and serve
helpers, CLAUDE.local.md and the git-ignore of the map folder. `build_graph` only reads its inputs; the caller
decides where graph.json is written (never inside the scanned repo).
"""

from __future__ import annotations

import json
import os
import re
from datetime import datetime, timezone
from typing import Any

from .common import compile_glob, fmt_num
from .names import fallback_file_name, fallback_route_name, route_key

NODE_KINDS = ["ui", "service", "worker", "library", "feature", "data", "config", "test", "script", "infra", "external"]
EDGE_KINDS = ["import", "call", "http", "rpc", "event", "queue", "data", "config"]
AUDIENCES = ["everyone", "developers"]

Obj = dict[str, Any]


def _is_str(v: Any) -> bool:
    return isinstance(v, str) and len(v) > 0


def _is_str_arr(v: Any) -> bool:
    return isinstance(v, list) and all(isinstance(x, str) for x in v)


def _js(v: Any) -> str:
    """How JavaScript prints a value inside a template string (messages quote it)."""
    if v is None:
        return "undefined"
    if v is True:
        return "true"
    if v is False:
        return "false"
    return str(v)


def _lev(a: str, b: str) -> int:
    dp = list(range(len(b) + 1))
    for i in range(1, len(a) + 1):
        prev = dp[0]
        dp[0] = i
        for j in range(1, len(b) + 1):
            tmp = dp[j]
            dp[j] = min(dp[j] + 1, dp[j - 1] + 1, prev + (0 if a[i - 1] == b[j - 1] else 1))
            prev = tmp
    return dp[len(b)]


def _closest(word: str, options: list[str]) -> str | None:
    best, best_d = None, float("inf")
    for o in options:
        d = _lev(word, o)
        if d < best_d:
            best_d, best = d, o
    return best if best_d <= max(2, len(word) / 3) else None


def _did_you_mean(word: str, options: list[str]) -> str:
    c = _closest(word, options)
    return f' — did you mean "{c}"?' if c else ""


def _or(*vals: Any) -> Any:
    """JavaScript's `a || b || c`: the first truthy value, else the last."""
    for v in vals[:-1]:
        if v:
            return v
    return vals[-1]


def _read_json(path: str) -> Any:
    with open(path, encoding="utf8") as fh:
        return json.load(fh)


def _iso_from_mtime(path: str) -> str:
    return datetime.fromtimestamp(os.stat(path).st_mtime, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.") + f"{int(os.stat(path).st_mtime * 1000) % 1000:03d}Z"


def build_graph(scan: Obj, arch: Any, out_dir: str | None = None, agent: str = "claude") -> Obj:
    """Return {"graph", "errors", "warnings", "report"}. `graph` is None when there are errors.

    out_dir is the map folder that may hold descriptions/*.json, custom-flows.json and recent-work.json (all optional).
    """
    errors: list[str] = []
    warnings: list[str] = []
    err = errors.append
    warn = warnings.append

    if not isinstance(arch, dict):
        return {"graph": None, "errors": ["architecture.json must be an object"], "warnings": [], "report": "✗ architecture.json must be an object"}

    # ---------- validate shape ----------
    project = arch.get("project")
    if not isinstance(project, dict) or not _is_str(project.get("name")):
        err("project.name is required")
    nodes_raw = arch.get("nodes")
    if not isinstance(nodes_raw, list) or not nodes_raw:
        err("nodes must be a non-empty array")
    nodes: list[Any] = nodes_raw if isinstance(nodes_raw, list) else []
    arch_edges = arch["edges"] if isinstance(arch.get("edges"), list) else []
    flows = arch["flows"] if isinstance(arch.get("flows"), list) else []
    annotations = arch["annotations"] if isinstance(arch.get("annotations"), list) else []
    include = arch["include"] if _is_str_arr(arch.get("include")) else ["code"]
    ignore_globs = [compile_glob(g) for g in (arch["ignore"] if _is_str_arr(arch.get("ignore")) else [])]
    aud = arch.get("audience")
    if "audience" in arch and aud not in AUDIENCES:
        err(f'audience "{_js(aud)}" must be one of {", ".join(AUDIENCES)}{_did_you_mean(_js(aud), AUDIENCES)}')
    audience = aud if aud in AUDIENCES else "everyone"

    by_id: dict[str, Obj] = {}
    for i, n in enumerate(nodes):
        where = f'nodes[{i}]{f" (\"{n["id"]}\")" if isinstance(n, dict) and n.get("id") else ""}'
        if not isinstance(n, dict):
            err(f"{where} must be an object")
            continue
        if not _is_str(n.get("id")):
            err(f"{where}.id is required")
            continue
        if not re.match(r"^[A-Za-z0-9_.\-]+\Z", n["id"]):
            err(f'{where}.id may only use letters, digits, "_", "-" and "."')
        if n["id"] == "unassigned":
            err(f'{where}.id "unassigned" is reserved')
        if n["id"] in by_id:
            err(f"{where}.id duplicates an earlier node")
        by_id[n["id"]] = n
        if not _is_str(n.get("label")):
            err(f"{where}.label is required")
        if n.get("kind") not in NODE_KINDS:
            err(f'{where}.kind "{_js(n.get("kind"))}" must be one of {", ".join(NODE_KINDS)}{_did_you_mean(_js(n.get("kind")), NODE_KINDS)}')
        for k in ("paths", "exclude", "packages", "hosts", "tags"):
            if k in n and not _is_str_arr(n[k]):
                err(f"{where}.{k} must be an array of strings")
        if n.get("kind") == "external" and n.get("paths"):
            warn(f"{where} is external but has paths; external nodes normally own no files")
    ids = list(by_id.keys())
    for n in nodes:
        if not isinstance(n, dict) or "parent" not in n:
            continue
        if n["parent"] not in by_id:
            err(f'node "{n.get("id")}".parent "{_js(n["parent"])}" does not exist{_did_you_mean(str(n["parent"]), ids)}')
    # cycles + depth
    depth_of: dict[str, int] = {}

    def depth(id_: str, seen: set[str] | None = None) -> int:
        if id_ in depth_of:
            return depth_of[id_]
        seen = set() if seen is None else seen
        if id_ in seen:
            err(f'node "{id_}" is part of a parent cycle')
            return 0
        seen.add(id_)
        n = by_id.get(id_)
        d = depth(n["parent"], seen) + 1 if n and n.get("parent") and n["parent"] in by_id else 0
        depth_of[id_] = d
        return d

    for node_id in ids:
        depth(node_id)

    # ---------- files ----------
    files_all = scan["files"]
    file_by_path = {f["path"]: f for f in files_all}
    included = [f for f in files_all if f["category"] in include and not any(g.test(f["path"]) for g in ignore_globs)]
    included_set = {f["path"] for f in included}

    # ---------- assign files to nodes ----------
    # A node's `exclude` also applies to its descendants, so "web excludes tests" holds all the way down.
    def inherited_excludes(n: Obj | None, seen: set[str] | None = None) -> list[str]:
        seen = set() if seen is None else seen
        if not n or n.get("id") in seen:
            return []
        seen.add(n["id"])
        own = n["exclude"] if _is_str_arr(n.get("exclude")) else []
        return [*own, *(inherited_excludes(by_id.get(n["parent"]), seen) if n.get("parent") else [])]

    matchers = []
    for order, n in enumerate([n for n in nodes if isinstance(n, dict) and n.get("id") and _is_str_arr(n.get("paths", []))]):
        paths = n.get("paths") or []
        matchers.append({
            "id": n["id"], "order": order, "depth": depth_of.get(n["id"], 0),
            "paths": [compile_glob(p) for p in paths],
            "exclude": [compile_glob(p) for p in inherited_excludes(n)],
            "hits": [0] * len(paths),
        })
    owner: dict[str, str] = {}
    ambiguous = 0
    ambiguous_ex: list[str] = []
    for f in included:
        best = None
        best_key: tuple[int, int] | None = None
        tie = None
        for m in matchers:
            if any(g.test(f["path"]) for g in m["exclude"]):
                continue
            spec = -1
            for i, g in enumerate(m["paths"]):
                if g.test(f["path"]):
                    m["hits"][i] += 1
                    spec = max(spec, g.specificity)
            if spec < 0:
                continue
            key = (m["depth"], spec)
            if best is None or key[0] > best_key[0] or (key[0] == best_key[0] and key[1] > best_key[1]):  # type: ignore[index]
                best, best_key, tie = m, key, None
            elif key == best_key:
                tie = m["id"]
        if tie:
            ambiguous += 1
            if len(ambiguous_ex) < 3:
                ambiguous_ex.append(f'{f["path"]} ({best["id"]} vs {tie})')  # type: ignore[index]
        owner[f["path"]] = best["id"] if best else "unassigned"
    for m in matchers:
        for i, h in enumerate(m["hits"]):
            if not h:
                warn(f'node "{m["id"]}" path "{m["paths"][i].glob}" matches no included file')
    if ambiguous:
        warn(f'{ambiguous} file(s) matched two sibling nodes equally; the first declared won. Make globs more specific or add an exclude. e.g. {"; ".join(ambiguous_ex)}')

    # ---------- endpoints ----------
    def resolve_endpoint(ref: Any, where: str) -> str | None:
        if not _is_str(ref):
            err(f"{where} must be a node id or file path")
            return None
        if ref in by_id:
            return f"n:{ref}"
        p = re.sub(r"^file:", "", ref)
        if p in included_set:
            return f"f:{p}"
        if p in file_by_path:
            err(f'{where} "{ref}" is a file that is not included (category {file_by_path[p]["category"]}); point at its node instead')
            return None
        err(f'{where} "{ref}" is neither a node id nor a scanned file{_did_you_mean(ref, ids)}')
        return None

    # ---------- links ----------
    links: dict[str, Obj] = {}

    def add_link(a: str | None, b: str | None, k: str, w: int | None = None, names: list[str] | None = None, label: str | None = None,
                 inferred: bool = False, desc: str | None = None, route: int | None = None, call_line: int | None = None) -> None:
        if not a or not b or a == b:
            return
        key = f"{a}|{b}|{k}"
        link = links.get(key)
        if link is None:
            link = {"a": a, "b": b, "k": k, "w": 0}
            links[key] = link
        link["w"] += w or 1
        if names:
            link["names"] = list(dict.fromkeys([*link.get("names", []), *names]))[:40]
        if label:
            labels = link.setdefault("labels", [])
            if label not in labels and len(labels) < 40:
                labels.append(label)
        if inferred:
            link["inferred"] = True
        if desc:
            link["desc"] = desc
        if route is not None:
            calls = link.setdefault("calls", [])
            if len(calls) < 80:
                calls.append([route, call_line or 0])

    # ---------- routes ----------
    routes_in = [r for r in scan["routes"] if r["file"] in included_set]
    route_idx = {f'{r["file"]}|{r["method"]}|{r["path"]}': i for i, r in enumerate(routes_in)}

    for e in scan["edges"]:
        if e["from"] in included_set and e["to"] in included_set:
            add_link(f'f:{e["from"]}', f'f:{e["to"]}', "import", w=e.get("count") or 1, names=e.get("names"))
    for h in scan["http"]:
        if h["from"] in included_set and h["to"] in included_set:
            add_link(f'f:{h["from"]}', f'f:{h["to"]}', "http", label=f'{h["method"]} {h["path"]}', inferred=True,
                     route=route_idx.get(f'{h["to"]}|{h["method"]}|{h["path"]}'), call_line=h.get("line"))

    # externals: packages / hosts claimed by nodes
    ext_ids = [e["id"] for e in scan["externals"]]
    pkg_matchers: list[Obj] = [{"id": n["id"], "globs": [compile_glob(p if ":" in p else f"*:{p}") for p in n["packages"]], "hits": 0}
                    for n in nodes if isinstance(n, dict) and n.get("packages")]
    host_matchers: list[Obj] = [{"id": n["id"], "globs": [compile_glob(h.lower()) for h in n["hosts"]], "hits": 0}
                     for n in nodes if isinstance(n, dict) and n.get("hosts")]
    for e in scan["extEdges"]:
        if e["from"] not in included_set:
            continue
        pkg_hit: Obj | None = next((pm for pm in pkg_matchers if any(g.test(e["pkg"]) for g in pm["globs"])), None)
        if pkg_hit:
            pkg_hit["hits"] += 1
            add_link(f'f:{e["from"]}', f'n:{pkg_hit["id"]}', "import", w=e["count"], names=[e["pkg"].split(":")[1]])
    for h in scan["hosts"]:
        if h["from"] not in included_set:
            continue
        host_hit: Obj | None = next((hm for hm in host_matchers if any(g.test(h["host"]) for g in hm["globs"])), None)
        if host_hit:
            host_hit["hits"] += 1
            add_link(f'f:{h["from"]}', f'n:{host_hit["id"]}', "http", label=h["host"], inferred=True)
    for pm in pkg_matchers:
        if not pm["hits"]:
            warn(f'node "{pm["id"]}" packages match nothing imported. Known: {", ".join(ext_ids[:8])}…')
    for hm in host_matchers:
        if not hm["hits"]:
            warn(f'node "{hm["id"]}" hosts match no host called from code')

    for i, e in enumerate(arch_edges):
        where = f"edges[{i}]"
        e = e if isinstance(e, dict) else {}
        if e.get("kind") not in EDGE_KINDS:
            err(f'{where}.kind "{_js(e.get("kind"))}" must be one of {", ".join(EDGE_KINDS)}{_did_you_mean(_js(e.get("kind")), EDGE_KINDS)}')
        a = resolve_endpoint(e.get("from"), f"{where}.from")
        b = resolve_endpoint(e.get("to"), f"{where}.to")
        if a and b and e.get("kind") in EDGE_KINDS:
            add_link(a, b, e["kind"], label=e.get("label"), desc=e.get("description"), w=1)

    # ---------- flows + annotations ----------
    out_flows: list[Obj] = []
    for i, fl in enumerate(flows):
        where = f"flows[{i}]"
        fl = fl if isinstance(fl, dict) else {}
        if not _is_str(fl.get("id")) or not _is_str(fl.get("title")):
            err(f"{where} needs id and title")
        steps_raw = fl.get("steps")
        if not isinstance(steps_raw, list) or len(steps_raw) < 2:
            err(f"{where}.steps needs at least 2 steps")
            continue
        steps = []
        for j, s in enumerate(steps_raw):
            s = s if isinstance(s, dict) else {}
            steps.append({"ref": resolve_endpoint(s.get("node"), f"{where}.steps[{j}].node"), "note": s.get("note") or ""})
        out_flows.append({"id": fl.get("id"), "title": fl.get("title"), "description": fl.get("description") or "", "steps": steps})

    # Flows people requested from the map. Steps use stable refs ("route:METHOD /path", "sym:<file>#<name>") so they
    # survive rebuilds; stale steps are dropped.
    custom_file = os.path.join(out_dir, "custom-flows.json") if out_dir else None
    if custom_file and os.path.exists(custom_file):
        custom: list[Any] = []
        try:
            custom = _read_json(custom_file).get("flows") or []
        except (ValueError, AttributeError) as e:
            warn(f"custom-flows.json is not valid JSON: {e}")
        route_at = {route_key(r): i for i, r in enumerate(routes_in)}

        def resolve_step(ref: Any) -> str | None:
            if not isinstance(ref, str):
                return None
            if ref.startswith("route:"):
                i = route_at.get(ref[6:])
                return None if i is None else f"r:{i}"
            if ref.startswith("sym:"):
                cut = ref.rfind("#")
                p, name = ref[4:cut], ref[cut + 1:]
                syms = (file_by_path.get(p) or {}).get("symbols") or []
                i = next((k for k, s in enumerate(syms) if s["name"] == name), -1)
                return f"s:{p}#{i}" if p in included_set and i >= 0 else None
            if ref.startswith("n:"):
                return ref if ref[2:] in by_id else None
            if ref.startswith("f:"):
                return ref if ref[2:] in included_set else None
            return None

        dropped = 0
        for fl in custom:
            raw_steps = fl.get("steps") or []
            steps = [{"ref": resolve_step(s.get("ref")), "note": s.get("note") or ""} for s in raw_steps]
            steps = [s for s in steps if s["ref"]]
            dropped += len(raw_steps) - len(steps)
            if len(steps) >= 2 and _is_str(fl.get("id")) and not any(x["id"] == fl["id"] for x in out_flows):
                out_flows.append({"id": fl["id"], "title": fl.get("title") or "Flow", "description": fl.get("description") or "", "steps": steps, "custom": True})
        if dropped:
            warn(f"{dropped} step(s) in custom-flows.json point at code that no longer exists and were left out.")

    # "Start here" tour: 3-8 narrated stops (node id or file path)
    out_tour: list[Obj] = []
    if "tour" in arch:
        if not isinstance(arch["tour"], list):
            err("tour must be an array of { node, title, note }")
        else:
            for i, s in enumerate(arch["tour"]):
                s = s if isinstance(s, dict) else {}
                ref = resolve_endpoint(s.get("node"), f"tour[{i}].node")
                if ref:
                    out_tour.append({"ref": ref, "title": s["title"] if _is_str(s.get("title")) else "", "note": s["note"] if _is_str(s.get("note")) else ""})

    # "Recent work": what the agent just changed, per task. Stale refs are warnings, never errors.
    out_recent: Obj | None = None
    recent_file = os.path.join(out_dir, "recent-work.json") if out_dir else None
    if recent_file and os.path.exists(recent_file):
        rw: Any = None
        try:
            rw = _read_json(recent_file)
        except ValueError as e:
            warn(f"recent-work.json is not valid JSON: {e}")
        r_idx = {route_key(r): i for i, r in enumerate(routes_in)}

        def resolve_recent(ref: Any) -> str | None:
            if not _is_str(ref):
                return None
            s = re.sub(r"^(route:|file:)", "", re.sub(r"^\./", "", ref.strip()))
            if s.startswith("n:"):
                return s if s[2:] in by_id else None
            if s.startswith("f:"):
                return s if s[2:] in included_set else None
            if s in by_id:
                return "n:" + s
            if s in included_set:
                return "f:" + s
            m = re.match(r"^([A-Za-z]+)\s+(/\S*)\Z", s)
            if m and f"{m.group(1).upper()} {m.group(2)}" in r_idx:
                return f"r:{r_idx[f'{m.group(1).upper()} {m.group(2)}']}"
            return None

        if rw is not None and not (isinstance(rw, dict) and isinstance(rw.get("tasks"), list)):
            warn('recent-work.json needs a "tasks" array (an empty one clears the highlights)')
        elif rw is not None:
            tasks: list[Obj] = []
            items: list[Obj] = []
            missing: list[Any] = []
            for ti, t in enumerate(rw["tasks"]):
                if not isinstance(t, dict) or not _is_str(t.get("title")):
                    warn(f"recent-work.json tasks[{ti}] needs a title")
                    continue
                task = {"title": t["title"], "request": t["request"] if _is_str(t.get("request")) else "", "summary": t["summary"] if _is_str(t.get("summary")) else ""}
                if _is_str(t.get("status")):
                    task["status"] = t["status"]
                tasks.append(task)
                for it in t["items"] if isinstance(t.get("items"), list) else []:
                    it = it if isinstance(it, dict) else {}
                    rid = resolve_recent(it.get("ref"))
                    if not rid:
                        missing.append(it.get("ref"))
                        continue
                    items.append({"id": rid, "task": len(tasks) - 1, "change": "new" if it.get("change") == "new" else "changed", "note": it["note"] if _is_str(it.get("note")) else ""})
            if missing:
                shown = ", ".join(_js(m) for m in missing[:5])
                warn(f"recent-work.json: {len(missing)} ref(s) aren't on the map and were left out (use a file path, a node id or \"METHOD /path\"): {shown}{'…' if len(missing) > 5 else ''}")
            out_recent = {"updatedAt": rw["updatedAt"] if _is_str(rw.get("updatedAt")) else _iso_from_mtime(recent_file), "tasks": tasks, "items": items}

    notes: dict[str, Obj] = {}
    for i, a in enumerate(annotations):
        if not isinstance(a, dict) or not _is_str(a.get("path")) or not _is_str(a.get("note")):
            err(f"annotations[{i}] needs path and note")
            continue
        if a["path"] not in included_set:
            err(f'annotations[{i}].path "{a["path"]}" is not an included file')
            continue
        note: Obj = {"note": a["note"]}
        if _is_str_arr(a.get("tags")):
            note["tags"] = a["tags"]
        notes[a["path"]] = note
    for ep in (project or {}).get("entrypoints") or []:
        if ep not in included_set:
            warn(f'project.entrypoints "{ep}" is not an included file')

    # ---------- names + descriptions (descriptions/*.json) ----------
    file_desc: dict[str, Obj] = {}
    route_desc: dict[str, Obj] = {}
    route_keys = {route_key(r) for r in routes_in}
    stale_files = 0
    stale_routes = 0
    stale_ex: list[str] = []
    desc_dir = os.path.join(out_dir, "descriptions") if out_dir else None

    def desc_entry(v: Obj) -> Obj:
        return {"name": v["name"].strip() if _is_str(v.get("name")) else None, "d": v["description"].strip() if _is_str(v.get("description")) else None,
                "review": v["review"] if _is_str(v.get("review")) else None}

    if desc_dir and os.path.isdir(desc_dir):
        for name in sorted(n for n in os.listdir(desc_dir) if n.endswith(".json")):
            try:
                d = _read_json(os.path.join(desc_dir, name))
            except ValueError as e:
                err(f"descriptions/{name} is not valid JSON: {e}")
                continue
            for p, v in (d.get("files") or {}).items():
                if not isinstance(v, dict):
                    err(f'descriptions/{name}: files["{p}"] must be {{ name, description }}')
                    continue
                if p not in included_set:
                    stale_files += 1
                    if len(stale_ex) < 3:
                        stale_ex.append(p)
                    continue
                file_desc[p] = desc_entry(v)
            for k, v in (d.get("routes") or {}).items():
                if not isinstance(v, dict):
                    err(f'descriptions/{name}: routes["{k}"] must be {{ name, description }}')
                    continue
                if k not in route_keys:
                    stale_routes += 1
                    continue
                route_desc[k] = desc_entry(v)
    if stale_files:
        warn(f"{stale_files} described file(s) no longer exist or aren't included (e.g. {', '.join(stale_ex)}). Remove them from descriptions/.")
    if stale_routes:
        warn(f"{stale_routes} described route(s) no longer match a route in the scan; remove or re-key them.")

    # ---------- stats ----------
    unassigned = [f for f in included if owner[f["path"]] == "unassigned"]
    stats: dict[str, Obj] = {id_: {"files": 0, "loc": 0, "langs": {}, "repos": {}} for id_ in [*ids, "unassigned"]}
    for f in included:
        cur: str | None = owner[f["path"]]
        # floorplan would crash on a parent that does not exist (already reported as an error); stop there instead
        while cur and cur in stats:
            s = stats[cur]
            s["files"] += 1
            s["loc"] += f["loc"]
            lang = f.get("lang") or f["category"]
            s["langs"][lang] = s["langs"].get(lang, 0) + f["loc"]
            if f.get("repo") is not None:
                s["repos"][f["repo"]] = True
            cur = None if cur == "unassigned" else (by_id.get(cur) or {}).get("parent")

    def stats_out(id_: str) -> Obj:
        s = stats[id_]
        return {"files": s["files"], "loc": s["loc"], "langs": s["langs"], "repos": list(s["repos"])}

    # ---------- report ----------
    pct = (len(unassigned) / len(included)) * 100 if included else 0
    report: list[str] = []
    if errors:
        report.append(f"✗ {len(errors)} error(s) in architecture.json:")
        report.extend(f"  - {e}" for e in errors)
    if warnings:
        report.append(f"! {len(warnings)} warning(s):")
        report.extend(f"  - {w}" for w in warnings[:40])
    report.append("")
    report.append(f"ASSIGNMENT  {len(included)} files ({'+'.join(include)}), {len(unassigned)} unassigned ({pct:.1f}%)")
    for n in [n for n in nodes if isinstance(n, dict) and n.get("id") and not n.get("parent")]:
        s = stats[n["id"]]
        report.append(f'  {n["id"]:<28} {s["files"]:>5} files {fmt_num(s["loc"]):>6} loc  [{n.get("kind")}]')
    if unassigned:
        by_dir: dict[str, int] = {}
        for f in unassigned:
            d = "/".join(f["path"].split("/")[:-1]) or "."
            by_dir[d] = by_dir.get(d, 0) + 1
        report.append("  unassigned, by directory:")
        for d, c in sorted(by_dir.items(), key=lambda kv: -kv[1])[:15]:
            report.append(f"    {c:>4}  {d}/")
    by_kind: dict[str, int] = {}
    for link in links.values():
        by_kind[link["k"]] = by_kind.get(link["k"], 0) + 1
    report.append(f'LINKS  {len(links)} ({", ".join(f"{k} {v}" for k, v in by_kind.items())})')
    described_files = sum(1 for f in included if (file_desc.get(f["path"]) or {}).get("d") or f.get("desc"))
    described_routes = sum(1 for r in routes_in if (route_desc.get(route_key(r)) or {}).get("d") or r.get("desc"))
    no_summary = [n["id"] for n in nodes if isinstance(n, dict) and n.get("id") and not _is_str(n.get("summary"))]
    review_count = sum(1 for d in [*file_desc.values(), *route_desc.values()] if d["review"])
    review_note = f" · {review_count} need review (code changed)" if review_count else ""
    report.append(f"DESCRIPTIONS  files {described_files}/{len(included)} · routes {described_routes}/{len(routes_in)} · modules {len(nodes) - len(no_summary)}/{len(nodes)}{review_note}")
    if no_summary:
        report.append(f"  modules without a summary: {', '.join(no_summary[:12])}{'…' if len(no_summary) > 12 else ''}")
    if pct > 10:
        report.append(f"  Unassigned is {pct:.0f}%: add nodes or globs for the directories above (or \"ignore\" them) and rebuild.")

    result: Obj = {"graph": None, "errors": errors, "warnings": warnings, "report": "\n".join(report),
                   "counts": {"files": len(included), "unassigned": len(unassigned), "links": len(links), "described_files": described_files, "described_routes": described_routes}}
    if errors:
        return result

    # ---------- the graph ----------
    graph_nodes = [
        {"id": n["id"], "parent": n.get("parent") or None, "label": n["label"], "kind": n["kind"], "summary": n.get("summary") or "", "details": n.get("details") or "",
         "tags": n.get("tags") or [], "paths": n.get("paths") or [], "packages": n.get("packages") or [], "hosts": n.get("hosts") or [], "stats": stats_out(n["id"])}
        for n in nodes
    ]
    if unassigned:
        graph_nodes.append({"id": "unassigned", "parent": None, "label": "Unassigned", "kind": "misc",
                            "summary": "Files no node claims. Add globs in architecture.json to place them.", "details": "", "tags": [], "paths": [], "packages": [],
                            "hosts": [], "stats": stats_out("unassigned")})

    graph_files = []
    for f in included:
        d = file_desc.get(f["path"])
        row: Obj = {
            "p": f["path"], "n": owner[f["path"]], "r": f.get("repo"), "l": f.get("lang") or f["category"], "loc": f["loc"],
            "name": _or(d and d["name"], f.get("name"), fallback_file_name(f["path"])),
            "d": _or(d and d["d"], f.get("desc"), f.get("doc"), ""),
        }
        if not _or(d and d["d"], f.get("desc"), None):
            row["auto"] = True
        if f.get("doc"):
            row["doc"] = f["doc"]
        if f.get("tooLarge"):
            row["tooLarge"] = True
        if d and d["review"]:
            row["review"] = d["review"]
        if f.get("h"):
            row["h"] = f["h"]
            row["sig"] = f.get("sig")
        if f.get("symbols") is not None:
            row["s"] = [[s["name"], s["kind"], s["line"], 1 if s.get("default") else 0, s.get("doc") or ""] for s in f["symbols"]]
        if f["path"] in notes:
            row.update(notes[f["path"]])
        graph_files.append(row)

    graph_routes = []
    for r in routes_in:
        d = route_desc.get(route_key(r))
        row = {"f": r["file"], "m": r["method"], "p": r["path"], "l": r["line"], "h": r.get("handler") or None,
               "name": _or(d and d["name"], r.get("name"), fallback_route_name(r)), "d": _or(d and d["d"], r.get("desc"), r.get("doc"), "")}
        if not _or(d and d["d"], r.get("desc"), None):
            row["auto"] = True
        if d and d["review"]:
            row["review"] = d["review"]
        for k_in, k_out in (("doc", "doc"), ("access", "access"), ("who", "who"), ("publicBecause", "publicBecause")):
            if r.get(k_in):
                row[k_out] = r[k_in]
        graph_routes.append(row)

    graph: Obj = {
        "schema": "floorplan/graph@1",
        "meta": {
            "generatedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.") + f"{datetime.now(timezone.utc).microsecond // 1000:03d}Z",
            "scanAt": scan.get("generatedAt"), "rootName": scan.get("rootName"), "root": scan.get("root"), "audience": audience, "agent": agent,
            "repos": [{k: r.get(k) for k in ("path", "name", "branch", "head", "remote")} for r in scan["repos"]],
            "counts": {"files": len(included), "loc": sum(f["loc"] for f in included), "unassigned": len(unassigned)},
        },
        "project": project,
        "nodes": graph_nodes,
        "files": graph_files,
        "routes": graph_routes,
        "links": list(links.values()),
        "flows": out_flows,
        "tour": out_tour,
    }
    if out_recent and out_recent["items"]:
        graph["recent"] = out_recent
    result["graph"] = graph
    return result


def build_files(scan_file: str, arch_file: str, out_dir: str | None = None, agent: str = "claude") -> Obj:
    """Like build_graph, reading the scan and the architecture from files. A broken architecture file is an error, not a crash."""
    scan = _read_json(scan_file)
    try:
        arch = _read_json(arch_file)
    except ValueError as e:
        msg = f"architecture.json is not valid JSON: {e}"
        return {"graph": None, "errors": [msg], "warnings": [], "report": f"✗ {msg}"}
    return build_graph(scan, arch, out_dir, agent)
