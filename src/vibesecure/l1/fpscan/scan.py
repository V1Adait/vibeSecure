"""Floorplan's scan: discover every repo under a codebase root, list files, extract imports, symbols and HTTP
routes/calls, resolve them, and return (or write) the scan as one JSON-able dict.

Ported to Python from floorplan (https://github.com/haydenschmitty/floorplan), scripts/scan.mjs:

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

Not ported here: the health findings and app screens hooks of the original (health is a later step, screens
are not wanted), and the printed summary (the author step builds its own). The scan only reads the scanned
repo; the output file is written wherever the caller says.
"""

from __future__ import annotations

import hashlib
import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from vibesecure.l1.fpscan.common import (
    HARD_IGNORE_DIRS,
    LEGACY_MAP_DIR,
    MAP_DIR,
    JsonLoose,
    MAX_CONFIG_BYTES,
    classify,
    discover,
    explain_git_error,
    git_info,
    is_map_dir,
    list_git_files,
    to_posix,
)
from vibesecure.l1.fpscan.extract import callable_calls_via, extract
from vibesecure.l1.fpscan.resolve import create_resolver
from vibesecure.l1.fpscan.routes import match_calls, resolve_routes

Obj = dict[str, Any]


def _sha12(text: str) -> str:
    return hashlib.sha1(text.encode("utf8", "surrogatepass")).hexdigest()[:12]


def _count_lines(abs_path: str) -> int:
    """Lines in a file, read in chunks so a huge file is never held in memory at once."""
    n = 0
    last = b"\n"
    try:
        with open(abs_path, "rb") as fh:
            while chunk := fh.read(1 << 20):
                n += chunk.count(b"\n")
                last = chunk[-1:]
    except OSError:
        return 0
    return n + (0 if last == b"\n" else 1)


def scan_repo(root: str, max_file_kb: int = 2048, include_worktrees: bool = False) -> Obj:
    """The scan of everything under `root`, in floorplan's scan.json shape."""
    root = os.path.abspath(root)
    max_bytes = max_file_kb * 1024

    # ---------- 1. discover repos and files ----------
    found = discover(root, include_worktrees=include_worktrees)
    repos: list[Obj] = []
    file_list: list[Obj] = []  # {path, repo}
    seen: set[str] = set()
    map_dirs: dict[str, bool] = {}  # map folders (ours, or an old show-code/ one) are output, not code

    def in_map(p: str) -> bool:
        segs = p.split("/")
        for i in range(len(segs) - 1):
            if segs[i] not in (MAP_DIR, LEGACY_MAP_DIR):
                continue
            d = "/".join(segs[: i + 1])
            if d not in map_dirs:
                map_dirs[d] = is_map_dir(os.path.join(root, d))
            if map_dirs[d]:
                return True
        return False

    def ignored_by_dir(p: str) -> bool:
        return any(seg in HARD_IGNORE_DIRS for seg in p.split("/")) or in_map(p)

    # A repo git can't list would otherwise add nothing to the map without a word, so each one is recorded as a problem.
    problems: list[Obj] = []
    for r in found["repos"]:
        listed, error = list_git_files(r["abs"])
        if listed is None:
            name = os.path.basename(root) if r["path"] == "." else r["path"]
            problems.append({"code": "git_failed", "repo": r["path"], "message": f"{name} adds no files to the map: {explain_git_error(error, r['abs'])}", "error": error})
        info = git_info(r["abs"])
        prefix = "" if r["path"] == "." else r["path"] + "/"
        count = 0
        for name_in_repo in listed or []:
            p = prefix + name_in_repo
            if p in seen or ignored_by_dir(p):
                continue
            seen.add(p)
            file_list.append({"path": p, "repo": r["path"]})
            count += 1
        row: Obj = {"path": r["path"], "name": os.path.basename(r["abs"]), **info, "files": count}
        if listed is None:
            row["listed"] = False
        if r["worktreeOf"]:
            row["worktreeOf"] = to_posix(r["worktreeOf"])
        repos.append(row)
    for p in found["loose"]:
        if p not in seen and not in_map(p):
            seen.add(p)
            file_list.append({"path": p, "repo": None})
    if not file_list:
        problems.append({"code": "no_files", "message": f"No files found under {to_posix(root)}, so the map would be empty. Check the path."})

    # ---------- 2. classify, read, extract ----------
    files: list[Obj] = []
    for entry in file_list:
        p, repo = entry["path"], entry["repo"]
        abs_path = os.path.join(root, p)
        try:
            st = os.stat(abs_path)
        except OSError:
            continue
        if not os.path.isfile(abs_path):
            continue
        category, lang = classify(p, st.st_size)
        f: Obj = {"path": p, "repo": repo, "category": category, "lang": lang, "bytes": st.st_size, "loc": 0}
        if category in ("code", "config", "docs") and st.st_size <= max_bytes:
            try:
                src = Path(abs_path).read_bytes().decode("utf8", errors="replace")
            except OSError:
                src = ""
            if "\u0000" in src:
                f["category"] = "asset"
                files.append(f)
                continue
            f["loc"] = sum(1 for ln in src.split("\n") if ln.strip())
            if category == "code" and src:
                try:
                    f.update(extract(src, lang or "", p))
                except Exception as err:  # noqa: BLE001 - a file the extractor cannot read is noted, not fatal
                    f["extractError"] = str(err)
                # h: exact content. sig: the parts a description depends on (exports, routes, docstring), so
                # edits inside function bodies don't mark a file's description as stale.
                f["h"] = _sha12(src)
                f["sig"] = _sha12(
                    json.dumps(
                        [sorted(s["name"] for s in f.get("symbols") or []), sorted(f"{r['method']} {r['path']}" for r in f.get("routes") or []), f.get("doc") or ""],
                        separators=(",", ":"),
                        ensure_ascii=False,
                    )
                )
        elif category in ("code", "config", "docs"):
            # too big to read and parse, but still on the map: count its lines without loading it all
            f["tooLarge"] = True
            f["loc"] = _count_lines(abs_path)
        files.append(f)

    # ---------- 3. resolve imports ----------
    read_json = JsonLoose()
    resolve = create_resolver(root, files, read_json)
    edges: list[Obj] = []
    externals: dict[str, Obj] = {}
    ext_edges: list[Obj] = []
    unresolved = 0
    for f in files:
        if not f.get("imports"):
            continue
        for imp in f["imports"]:
            res = resolve(f, imp)
            if res.get("file") or res.get("files"):
                imp["files"] = res.get("files") or [res["file"]]
                if res.get("files"):
                    rnames = res.get("names") or []
                    targets = [(t, rnames[i] if i < len(rnames) else None) for i, t in enumerate(res["files"])]
                else:
                    targets = [(res["file"], None)]
                for to, sub_name in targets:
                    if to == f["path"]:
                        continue
                    edge: Obj = {"from": f["path"], "to": to, "names": [] if sub_name else (imp.get("names") or []), "line": imp.get("line")}
                    if imp.get("dynamic"):
                        edge["dynamic"] = True
                    edges.append(edge)
            elif res.get("external"):
                key = f"{res['eco']}:{res['external']}"
                e = externals.setdefault(key, {"eco": res["eco"], "name": res["external"], "count": 0, "files": set()})
                e["count"] += 1
                e["files"].add(f["path"])
                ext_edges.append({"from": f["path"], "pkg": key})
            elif res.get("unresolved"):
                unresolved += 1
    # merge duplicate edges (same from/to)
    edge_map: dict[tuple[str, str], Obj] = {}
    for e in edges:
        k = (e["from"], e["to"])
        prev = edge_map.get(k)
        if prev:
            prev["names"] = list(dict.fromkeys([*prev["names"], *e["names"]]))
            prev["count"] += 1
        else:
            edge_map[k] = {**e, "count": 1}

    # Firebase callable helpers used from other files: `import { callFunction } from '../lib/firebase'`,
    # then callFunction('approveItem', data) calls the approveItem function
    wrappers = {f["path"]: set(f["callableWrappers"]) for f in files if f.get("callableWrappers")}
    if wrappers:
        for f in files:
            via = [
                local
                for imp in f.get("imports") or []
                for local, orig in (imp.get("locals") or {}).items()
                if any(orig in wrappers.get(t, ()) for t in imp.get("files") or [])
            ]
            if not via:
                continue
            try:
                src = Path(os.path.join(root, f["path"])).read_bytes().decode("utf8", errors="replace")
            except OSError:
                continue
            for local in via:
                f["calls"] = [*(f.get("calls") or []), *callable_calls_via(src, local)]

    # ---------- 4. routes and HTTP calls ----------
    routes = resolve_routes(files)
    http = match_calls(files, routes)
    hosts = [{"from": f["path"], "host": h["host"], "line": h["line"]} for f in files for h in f.get("hosts") or []]

    # ---------- 5. the scan ----------
    # config files too big to be real ones (a tsconfig.json padded to megabytes) are noted, not read
    skipped = list(found["skipped"])
    for c in read_json.skipped:
        skipped.append({"path": to_posix(os.path.relpath(c["path"], root)), "reason": f"config file over {MAX_CONFIG_BYTES // 1024 // 1024} MB, not read ({round(c['bytes'] / 1024)} KB)"})

    out_files: list[Obj] = []
    for f in files:
        row = {k: f[k] for k in ("path", "repo", "category", "lang", "loc", "bytes")}
        if f.get("doc"):
            row["doc"] = f["doc"]
        if f.get("h"):
            row["h"] = f["h"]
            row["sig"] = f["sig"]
        if f.get("symbols"):
            row["symbols"] = f["symbols"]
        if f.get("tooLarge"):
            row["tooLarge"] = True
        if f.get("triggers"):
            row["triggers"] = f["triggers"]
        out_files.append(row)

    ext_counts: dict[tuple[str, str], int] = {}
    for e in ext_edges:
        ext_counts[(e["from"], e["pkg"])] = ext_counts.get((e["from"], e["pkg"]), 0) + 1

    out_edges: list[Obj] = []
    for e in edge_map.values():
        row = {"from": e["from"], "to": e["to"]}
        if e["names"]:
            row["names"] = e["names"]
        if e["count"] > 1:
            row["count"] = e["count"]
        if e.get("dynamic"):
            row["dynamic"] = True
        out_edges.append(row)

    return {
        "version": 1,
        "generatedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z",
        "root": to_posix(root),
        "rootName": os.path.basename(root),
        "repos": repos,
        "skipped": skipped,
        "files": out_files,
        "edges": out_edges,
        "externals": [{"id": f"{e['eco']}:{e['name']}", "eco": e["eco"], "name": e["name"], "imports": e["count"], "files": len(e["files"])} for e in externals.values()],
        "extEdges": [{"from": fr, "pkg": pkg, "count": n} for (fr, pkg), n in ext_counts.items()],
        "routes": routes,
        "http": http,
        "hosts": hosts,
        "problems": problems,
        "unresolvedImports": unresolved,
    }


def main(argv: list[str]) -> int:
    """python -m vibesecure.l1.fpscan.scan <root> [--out file]: for comparing against floorplan's own scan."""
    args = [a for a in argv if not a.startswith("--")]
    out = argv[argv.index("--out") + 1] if "--out" in argv else None
    if out:
        args = [a for a in args if a != out]
    scan = scan_repo(args[0] if args else ".")
    if out:
        Path(out).write_text(json.dumps(scan), encoding="utf8")
    c = sum(1 for f in scan["files"] if f["category"] == "code")
    print(f"{len(scan['files'])} files ({c} code), {len(scan['edges'])} import edges, {len(scan['routes'])} routes, {len(scan['http'])} http matches, {len(scan['externals'])} packages")
    for p in scan["problems"]:
        print("!", p["message"])
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
