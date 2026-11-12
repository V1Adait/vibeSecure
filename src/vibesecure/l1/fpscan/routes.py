"""Turn per-file route definitions and mounts into full paths, then match HTTP call literals to them.
This is what links a frontend repo to a backend repo when no import connects them.

Ported to Python from floorplan (https://github.com/haydenschmitty/floorplan), scripts/lib/routes.mjs:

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
"""

from __future__ import annotations

import re
from functools import reduce
from typing import Any

Obj = dict[str, Any]
A = re.A

_SEG_PARAM = re.compile(r"^(<[^>]*>|\{[^}]*\}|:\w+|\[\.{0,3}[^\]]*\]|\*{1,2}|\$\{[^}]*\})\Z", A)
_SEG_ANY = re.compile(r"\$\{|\{[^}]*\}", A)


def route_segments(p: str) -> list[str]:
    return ["*" if (_SEG_PARAM.match(s) or _SEG_ANY.search(s)) else s for s in p.split("/") if s]


TEST_FILE = re.compile(
    r"(^|/)(tests?|__tests__|spec|specs|e2e|fixtures?)/|\.(test|spec)\.[a-z]+\Z|(^|/)test_[^/]*\.py\Z|_test\.(py|go)\Z|(^|/)conftest\.py\Z", A
)


def join_path(*parts: str | None) -> str:
    return "/" + "/".join(x for x in (re.sub(r"^/+|/+$", "", p or "") for p in parts) if x)


def _at(files: list[str], idx: int) -> str | None:
    return files[idx] if 0 <= idx < len(files) else None


def mount_target(f: Obj, mount: Obj) -> Obj | None:
    """The file (and router variable, '*' = all) a mount statement points at."""
    imports = [i for i in f.get("imports") or [] if i.get("files")]
    if mount.get("spec"):
        imp = next((i for i in imports if i.get("spec") == mount["spec"]), None)
        return {"file": imp["files"][0], "v": "*"} if imp else None
    parts = mount["var"].split(".")
    head = parts[0]
    attr = parts[1] if len(parts) > 1 else None
    if f.get("lang") != "python":
        # JS: match the mounted name to the local binding of an import or require (every router can be called `router`)
        imp = next((i for i in imports if i.get("locals") and head in i["locals"]), None)
        return {"file": imp["files"][0] if imp else f["path"], "v": "*"}
    # First the import that binds the mounted name in this file: `from app.routes import campaigns as
    # campaign_routes` binds campaign_routes (not campaigns), and wins over `from app.platform import pricing`
    # whose module merely ends in a router's name (platform).
    def binds(imp: Obj) -> bool:
        if imp.get("from"):
            aliases = imp.get("aliases") or {}
            return head in aliases or (head in (imp.get("names") or []) and head not in aliases.values())
        return (imp.get("alias") or (imp.get("spec") or "").split(".")[0]) == head

    bound = next((i for i in imports if binds(i)), None)
    if bound and (attr or bound.get("from")):
        orig = (bound.get("aliases") or {}).get(head) or head
        names = bound.get("names") or []
        file = None
        if bound.get("from") and len(bound["files"]) > 1:
            file = _at(bound["files"], names.index(orig) if orig in names else -1)
        return {"file": file or bound["files"][0], "v": attr or orig}
    for imp in imports:
        names = imp.get("names")
        if attr and (imp.get("alias") == head or (imp.get("spec") or "").split(".")[-1] == head or (names and head in names)):
            idx = names.index(head) if names and head in names else (0 if names is None else -1)
            return {"file": _at(imp["files"], idx) or imp["files"][0], "v": attr}
        if not attr:
            orig = (imp.get("aliases") or {}).get(head) or head
            if names and orig in names:
                file = imp["files"][0] if len(imp["files"]) == 1 else (_at(imp["files"], names.index(orig)) or imp["files"][0])
                return {"file": file, "v": orig}
    return {"file": f["path"], "v": head}  # defined in the same file


def resolve_routes(files: list[Obj]) -> list[Obj]:
    """[{file, method, path, line, ...}] for every route, under every prefix it is mounted at."""
    # mounts_to[file] = [{from, v, prefix, mw}]   (v == '*' applies to every route in the file)
    mounts_to: dict[str, list[Obj]] = {}
    for f in files:
        for mount in [] if TEST_FILE.search(f["path"]) else f.get("mounts") or []:
            t = mount_target(f, mount)
            if not t:
                continue
            mounts_to.setdefault(t["file"], []).append({"from": f["path"], "v": t["v"], "prefix": mount.get("prefix"), "mw": mount.get("mw") or []})

    # Every prefix a file's routes live under, composing nested mounts (a router mounted into a router that is
    # itself mounted), e.g. app.use('/api', api) + api.use('/users', users) -> /api/users. Each file's answer is
    # remembered, and a file has at most MAX_PREFIXES of them.
    MAX_PREFIXES = 50
    prefix_memo: dict[str, list[str]] = {}
    mw_memo: dict[str, list[str]] = {}

    def select(file: str, v: str | None) -> list[Obj]:
        return [m for m in mounts_to.get(file, []) if v is None or m["v"] == "*" or m["v"] == v]

    def outer_prefixes(file: str, v: str | None, seen: frozenset[str] = frozenset()) -> list[str]:
        key = f"{file}|{v or ''}"
        if key in prefix_memo:
            return prefix_memo[key]
        ms = select(file, v)
        if not ms or file in seen:
            return [""]
        nxt = seen | {file}
        out: dict[str, None] = {}
        for m in ms:
            for p in [""] if m["from"] == file else outer_prefixes(m["from"], None, nxt):
                if len(out) < MAX_PREFIXES:
                    out[join_path(p, m["prefix"])] = None
        prefix_memo[key] = list(out)
        return prefix_memo[key]

    # Middleware applied where a file's routers are mounted, all the way up: app.use('/admin', requireStaff, admin)
    # then admin.use('/orders', orders) puts requireStaff in front of every route in orders.
    def mount_mw(file: str, v: str | None, seen: frozenset[str] = frozenset()) -> list[str]:
        key = f"{file}|{v or ''}"
        if key in mw_memo:
            return mw_memo[key]
        ms = select(file, v)
        if not ms or file in seen:
            return []
        nxt = seen | {file}
        # a route is only as protected as its least-protected mount
        each = [[*m["mw"], *([] if m["from"] == file else mount_mw(m["from"], None, nxt))] for m in ms]
        mw_memo[key] = reduce(lambda a, b: [x for x in a if x in b], each)
        return mw_memo[key]

    # Firebase deploys a function under the name the functions entry file exports it as, so
    # `export { approveItem as approve } from './items'` renames it: `${file}|approveItem` -> ['approve']
    exported_as: dict[str, list[str]] = {}
    for f in files:
        for imp in f.get("imports") or []:
            if not imp.get("exported") or not imp.get("files"):
                continue
            for as_, orig in imp["exported"].items():
                if as_ == orig:
                    continue
                k = f"{imp['files'][0]}|{orig}"
                exported_as[k] = [*exported_as.get(k, []), as_]

    # onRequest(app) serves an Express app under the function's name; its own routes are the endpoints
    by_path = {f["path"]: f for f in files}

    def wraps_app(file: str, prefix: str) -> bool:
        for to, ms in mounts_to.items():
            if any(m["from"] == file and m["prefix"] == prefix for m in ms):
                if any(r.get("framework") != "firebase" for r in (by_path.get(to) or {}).get("routes") or []):
                    return True
        return False

    routes: list[Obj] = []
    for f in files:
        # Test files define throwaway apps and stub servers; their routes aren't part of the system.
        if not f.get("routes") or TEST_FILE.search(f["path"]):
            continue
        for r in f["routes"]:
            if r.get("framework") == "firebase":
                if r["method"] == "ANY" and wraps_app(f["path"], r["path"]):
                    continue
                # served at its own name, whatever the file's routers are mounted under
                for name in exported_as.get(f"{f['path']}|{r.get('handler')}") or [r.get("handler")]:
                    row: Obj = {"file": f["path"], "method": r["method"], "path": "/" + str(name), "line": r["line"], "handler": name, "framework": "firebase"}
                    if r.get("doc"):
                        row["doc"] = r["doc"]
                    routes.append(row)
                continue
            def_prefix = (r.get("var") and (f.get("routers") or {}).get(r["var"])) or ""
            mw = mount_mw(f["path"], r.get("var"))
            for mp in outer_prefixes(f["path"], r.get("var")):
                row = {"file": f["path"], "method": r["method"], "path": join_path(mp, def_prefix, r["path"]), "line": r["line"]}
                if r.get("handler"):
                    row["handler"] = r["handler"]
                if r.get("doc"):
                    row["doc"] = r["doc"]
                if mw:
                    row["mountMw"] = mw
                routes.append(row)
    return dedupe(routes, lambda r: f"{r['file']}|{r['method']}|{r['path']}")


def dedupe(items: list[Obj], key: Any) -> list[Obj]:
    seen: set[str] = set()
    out = []
    for x in items:
        k = key(x)
        if k in seen:
            continue
        seen.add(k)
        out.append(x)
    return out


def score(c: list[str], r: list[str]) -> Obj | None:
    """Score how well a call path matches a route path; None when they can't match."""
    n = min(len(c), len(r))
    if n == 0:
        return None
    literal = wild = loose = 0
    for i in range(1, n + 1):
        a, b = c[-i], r[-i]
        if a == b and a != "*":
            literal += 1
        elif b == "*":
            wild += 1  # route parameter: matches anything
        elif a == "*":
            loose += 1  # call interpolation vs a fixed route segment: possible, less likely
        else:
            return None
    wild += loose
    extra = max(len(c), len(r)) - n
    if literal == 0:
        return None
    # thin evidence (one literal segment under an unknown prefix): only kept if the prefix matches what this
    # caller is known to use, see match_calls
    weak = (literal == 1 and wild == 0 and extra > 2) or (literal == 1 and wild > 0 and extra > 0)
    # the part of the route the call didn't spell out, usually the client's base URL ("api/store")
    prefix = "/".join(r[: len(r) - n]) if len(r) > len(c) else ""
    return {"s": literal * 3 + wild - loose * 0.8 - extra * 0.5 + (1 if extra == 0 else 0) - (100 if weak else 0), "literal": literal, "prefix": prefix, "weak": weak}


def _dir(p: str) -> str:
    return "/".join(p.split("/")[:-1])


def match_calls(files: list[Obj], routes: list[Obj]) -> list[Obj]:
    """Match call literals against resolved routes. Ties are broken by the caller's learned base prefix: if a
    client's unambiguous calls all land under /api/store, its ambiguous `/orders` means /api/store/orders, not
    /api/admin/orders. [{from, to, method, path, call, line, routeLine}]"""
    rs = [{**r, "segs": route_segments(r["path"])} for r in routes]
    pending: list[Obj] = []
    learned: dict[str, dict[str, int]] = {}

    def learn(key: str, prefix: str) -> None:
        m = learned.setdefault(key, {})
        m[prefix] = m.get(prefix, 0) + 1

    for f in files:
        for call in f.get("calls") or []:
            cs = route_segments(call["path"])
            best = float("-inf")
            hits: list[Obj] = []
            for r in rs:
                if r["file"] == f["path"]:
                    continue
                # a Firebase callable (CALL) is only ever reached through httpsCallable, and only reaches callables
                if (call.get("method") == "CALL") != (r["method"] == "CALL"):
                    continue
                if call.get("method") and r["method"] != "ANY" and r["method"] != call["method"]:
                    continue
                sc = score(cs, r["segs"])
                if not sc:
                    continue
                if sc["s"] > best:
                    best = sc["s"]
                    hits = [{"r": r, **sc}]
                elif sc["s"] == best:
                    hits.append({"r": r, **sc})
            if not hits:
                continue
            pending.append({"f": f, "call": call, "hits": hits})
            if not hits[0]["weak"] and len({h["r"]["file"] for h in hits}) == 1:
                learn(f["path"], hits[0]["prefix"])
                learn(_dir(f["path"]), hits[0]["prefix"])

    def top(key: str) -> str | None:
        m = learned.get(key)
        return sorted(m.items(), key=lambda kv: -kv[1])[0][0] if m else None

    out: list[Obj] = []
    for item in pending:
        f, call, hits = item["f"], item["call"], item["hits"]
        keep = hits
        own = top(f["path"])
        pref = own if own is not None else top(_dir(f["path"]))
        # weak matches need the caller's own track record, not a neighbour's
        if hits[0]["weak"]:
            keep = [] if own is None else [h for h in hits if h["prefix"] == own]
            if not keep:
                continue
        # no method visible at the call site: fetch's default is GET
        if not call.get("method") and any(h["r"]["method"] == "GET" for h in keep) and len({h["r"]["method"] for h in keep}) > 1:
            keep = [h for h in keep if h["r"]["method"] in ("GET", "ANY")]
        if len({h["r"]["file"] for h in keep}) > 1:
            narrowed = [] if pref is None else [h for h in keep if h["prefix"] == pref]
            if narrowed:
                keep = narrowed
        if len({h["r"]["file"] for h in keep}) > 3:
            continue
        for h in keep:
            r = h["r"]
            out.append({"from": f["path"], "to": r["file"], "method": r["method"], "path": r["path"], "call": call["path"], "line": call["line"], "routeLine": r["line"]})
    return dedupe(out, lambda e: f"{e['from']}|{e['to']}|{e['method']}|{e['path']}")
