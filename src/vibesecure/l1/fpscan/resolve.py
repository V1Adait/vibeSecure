"""Resolve import specifiers to files in the codebase, or to named external packages.

Ported to Python from floorplan (https://github.com/haydenschmitty/floorplan), scripts/lib/resolve.mjs:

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

import os
import posixpath
import re
from pathlib import Path
from typing import Any, Callable

Obj = dict[str, Any]

NODE_BUILTINS = {
    "assert", "async_hooks", "buffer", "child_process", "cluster", "console", "constants", "crypto", "dgram", "dns", "domain",
    "events", "fs", "http", "http2", "https", "inspector", "module", "net", "os", "path", "perf_hooks", "process", "punycode",
    "querystring", "readline", "repl", "stream", "string_decoder", "timers", "tls", "tty", "url", "util", "v8", "vm", "wasi",
    "worker_threads", "zlib", "test",
}
PY_STDLIB = set(
    "__future__ abc argparse array ast asyncio atexit base64 bisect builtins bz2 calendar cgi cmath codecs collections colorsys concurrent configparser contextlib contextvars copy csv ctypes curses dataclasses datetime decimal difflib dis email encodings enum errno faulthandler fcntl filecmp fileinput fnmatch fractions ftplib functools gc getopt getpass gettext glob graphlib gzip hashlib heapq hmac html http imaplib importlib inspect io ipaddress itertools json keyword linecache locale logging lzma mailbox math mimetypes mmap multiprocessing netrc numbers operator optparse os pathlib pdb pickle pkgutil platform plistlib poplib posixpath pprint profile pstats pty queue quopri random re readline reprlib resource rlcompleter runpy sched secrets select selectors shelve shlex shutil signal site smtplib socket socketserver sqlite3 ssl stat statistics string stringprep struct subprocess sys sysconfig syslog tarfile tempfile termios textwrap threading time timeit tkinter token tokenize tomllib trace traceback tracemalloc tty turtle types typing typing_extensions unicodedata unittest urllib uuid venv warnings wave weakref webbrowser winreg wsgiref xml xmlrpc zipfile zipimport zlib zoneinfo".split(" ")
)
RUST_STD = {"std", "core", "alloc", "crate", "self", "super"}

JS_EXTS = [".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".mts", ".cts", ".vue", ".svelte", ".d.ts", ".json"]


# Node's path.posix, which differs from Python's posixpath on empty results and trailing slashes.
def dirname(p: str) -> str:
    d = posixpath.dirname(p.rstrip("/") if p != "/" else p)
    return d or "."


def pjoin(*parts: str) -> str:
    kept = [p for p in parts if p != ""]
    return pnormalize(posixpath.join(*kept)) if kept else "."


def pnormalize(p: str) -> str:
    n = posixpath.normpath(p) if p else "."
    return n + "/" if p.endswith("/") and n not in ("/", ".") and not n.endswith("/") else n


def basename(p: str, ext: str = "") -> str:
    b = posixpath.basename(p.rstrip("/"))
    return b[: -len(ext)] if ext and b.endswith(ext) and b != ext else b


def _first(files: list[str], idx: int) -> str | None:
    return files[idx] if 0 <= idx < len(files) else None


Resolver = Callable[[Obj, Obj], Obj]


def create_resolver(root: str, files: list[Obj], read_json: Callable[[str], Any]) -> Resolver:
    file_set = {f["path"] for f in files}

    def dirs_with(name: str) -> list[str]:
        return [dirname(f["path"]) for f in files if basename(f["path"]) == name]

    # ---- JS: tsconfig/jsconfig paths + workspace packages ----
    tsconfig_cache: dict[str, Obj | None] = {}

    def load_tsconfig(file: str) -> Obj | None:
        if file in tsconfig_cache:
            return tsconfig_cache[file]
        # Marked as "nothing" while it's being read, so a config whose "extends" leads back to itself (directly
        # or through others) ends there instead of going round until the scan runs out of stack.
        tsconfig_cache[file] = None
        cfg: Obj | None = None
        js = read_json(os.path.join(root, file))
        if js is not None and isinstance(js, dict):
            d = dirname(file)
            opts = js.get("compilerOptions") or {}
            opts_dir = d
            ext = js.get("extends")
            if not opts.get("paths") and not opts.get("baseUrl") and isinstance(ext, str) and ext.startswith("."):
                ext_file = pnormalize(pjoin(d, ext if ext.endswith(".json") else ext + ".json"))
                base = load_tsconfig(ext_file) if ext_file in file_set else None
                if base:
                    opts = base["raw"]
                    opts_dir = base["optsDir"]
            base_dir = pnormalize(pjoin(opts_dir, opts["baseUrl"])) if opts.get("baseUrl") else opts_dir
            cfg = {"raw": opts, "optsDir": opts_dir, "baseDir": base_dir, "hasBaseUrl": bool(opts.get("baseUrl")), "paths": list((opts.get("paths") or {}).items())}
        tsconfig_cache[file] = cfg
        return cfg

    nearest_cache: dict[str, Obj | None] = {}

    def nearest_tsconfig(d: str) -> Obj | None:
        if d in nearest_cache:
            return nearest_cache[d]
        found: Obj | None = None
        for name in ("tsconfig.json", "jsconfig.json"):
            f = name if d == "." else f"{d}/{name}"
            if f in file_set:
                found = load_tsconfig(f)
                if found:
                    break
        if not found and d not in (".", ""):
            found = nearest_tsconfig(dirname(d))
        nearest_cache[d] = found
        return found

    workspace_pkgs: dict[str, Obj] = {}
    for d in dirs_with("package.json"):
        pj = read_json(os.path.join(root, d, "package.json"))
        if isinstance(pj, dict) and pj.get("name"):
            workspace_pkgs[pj["name"]] = {"dir": d, "pj": pj}

    def try_js_file(p: str) -> str | None:
        p = pnormalize(p)
        if p in file_set and not p.endswith("/"):
            return p
        for ext in JS_EXTS:
            if p + ext in file_set:
                return p + ext
        js_to_ts = re.sub(r"\.(m|c)?jsx?\Z", "", p, count=1)
        if js_to_ts != p:
            for ext in (".ts", ".tsx", ".mts", ".cts"):
                if js_to_ts + ext in file_set:
                    return js_to_ts + ext
        for ext in JS_EXTS:
            if f"{p}/index{ext}" in file_set:
                return f"{p}/index{ext}"
        return None

    def resolve_js(frm: str, spec: str) -> Obj:
        if spec.startswith("."):
            hit = try_js_file(pjoin(dirname(frm), spec))
            return {"file": hit} if hit else {"unresolved": True}
        cfg = nearest_tsconfig(dirname(frm))
        if cfg:
            for pattern, targets in cfg["paths"]:
                star = pattern.find("*")
                if star == -1:
                    matched = "" if spec == pattern else None
                elif spec.startswith(pattern[:star]) and spec.endswith(pattern[star + 1 :]):
                    matched = spec[star : len(spec) - (len(pattern) - star - 1)]
                else:
                    matched = None
                if matched is None:
                    continue
                for t in targets if isinstance(targets, list) else []:
                    hit = try_js_file(pjoin(cfg["baseDir"], matched.join(t.split("*"))))
                    if hit:
                        return {"file": hit}
            if cfg["hasBaseUrl"]:
                hit = try_js_file(pjoin(cfg["baseDir"], spec))
                if hit:
                    return {"file": hit}
        if spec.startswith("node:"):
            return {"builtin": True}
        parts = spec.split("/")
        scoped = spec.startswith("@")
        pkg_name = "/".join(parts[:2]) if scoped else parts[0]
        sub = "/".join(parts[2:] if scoped else parts[1:])
        ws = workspace_pkgs.get(pkg_name)
        if ws:
            if sub:
                hit = try_js_file(pjoin(ws["dir"], sub)) or try_js_file(pjoin(ws["dir"], "src", sub))
                if hit:
                    return {"file": hit}
            pj = ws["pj"]
            exp = pj.get("exports")
            dot = exp.get(".") if isinstance(exp, dict) else None
            dot_d = dot if isinstance(dot, dict) else {}
            exp_entry = exp if isinstance(exp, str) else (dot_d.get("import") or dot_d.get("default") or (dot if isinstance(dot, str) else None))
            for e in (pj.get("source"), exp_entry, pj.get("module"), pj.get("main"), "src/index", "index"):
                if not isinstance(e, str):
                    continue
                hit = try_js_file(pjoin(ws["dir"], e))
                if hit:
                    return {"file": hit}
        if pkg_name in NODE_BUILTINS:
            return {"builtin": True}
        if re.match(r"[@a-z0-9]", pkg_name, re.I):
            return {"external": pkg_name, "eco": "npm"}
        return {"unresolved": True}

    # ---- Python ----
    py_roots_cache: dict[str, list[str]] = {}

    def py_roots_for(frm: str, repo_path: str | None) -> list[str]:
        d = dirname(frm)
        key = f"{d}|{repo_path}"
        if key in py_roots_cache:
            return py_roots_cache[key]
        roots: list[str] = []
        repo_root = "" if repo_path in (".", None) else repo_path
        while True:
            roots.append("" if d == "." else d)
            if d == repo_root or d in (".", ""):
                break
            d = dirname(d)
        roots.append(repo_root + "/src" if repo_root else "src")
        py_roots_cache[key] = roots
        return roots

    def try_py_module(base: str) -> str | None:
        b = re.sub(r"^/+", "", base)
        if b + ".py" in file_set:
            return b + ".py"
        if b + "/__init__.py" in file_set:
            return b + "/__init__.py"
        if b + ".pyi" in file_set:
            return b + ".pyi"
        return None

    def resolve_py(frm: str, imp: Obj, repo_path: str | None) -> Obj:
        spec = imp["spec"]
        if spec.startswith("."):
            dots = len(re.match(r"\.+", spec).group(0))  # type: ignore[union-attr]
            base = dirname(frm)
            for _ in range(1, dots):
                base = dirname(base)
            rest = spec[dots:].replace(".", "/")
            mod_base = pjoin(base, rest) if rest else base
            mod = try_py_module(mod_base) if rest else None
            names = imp.get("names") or []
            subs = [s for s in (try_py_module(pjoin(mod_base, n)) for n in names) if s]
            if subs:
                return {"files": subs, "names": names, "module": mod}
            if mod:
                return {"file": mod}
            if not rest:
                init = try_py_module(base)
                if init:
                    return {"file": init}
            return {"unresolved": True}
        top = spec.split(".")[0]
        mod_path = spec.replace(".", "/")
        for r in py_roots_for(frm, repo_path):
            base = f"{r}/{mod_path}" if r else mod_path
            if imp.get("from") and imp.get("names"):
                subs = [s for s in (try_py_module(f"{base}/{n}") for n in imp["names"]) if s]
                if subs:
                    return {"files": subs, "names": imp["names"], "module": try_py_module(base)}
            hit = try_py_module(base)
            if hit:
                return {"file": hit}
            # `import a.b.c` where only a/b exists
            parts = mod_path.split("/")[:20]  # no real module path is deeper; each try joins them again
            for k in range(len(parts) - 1, 0, -1):
                h = try_py_module((r + "/" if r else "") + "/".join(parts[:k]))
                if h:
                    return {"file": h}
        if top in PY_STDLIB:
            return {"builtin": True}
        return {"external": top, "eco": "pypi"}

    # ---- Go ----
    go_mods: list[Obj] = []
    for d in dirs_with("go.mod"):
        try:
            txt = Path(os.path.join(root, d, "go.mod")).read_text(encoding="utf8", errors="replace")
        except OSError:
            continue
        m = re.search(r"^module\s+(\S+)", txt, re.M | re.A)
        if m:
            go_mods.append({"dir": d, "module": m.group(1)})
    go_mods.sort(key=lambda m: -len(m["module"]))
    go_dir_files: dict[str, list[str]] = {}
    for f in files:
        if f["path"].endswith(".go") and not f["path"].endswith("_test.go"):
            go_dir_files.setdefault(dirname(f["path"]), []).append(f["path"])

    def resolve_go(frm: str, spec: str) -> Obj:
        for m in go_mods:
            if spec == m["module"] or spec.startswith(m["module"] + "/"):
                d = pnormalize(pjoin(m["dir"], spec[len(m["module"]) :]))
                lst = go_dir_files.get("." if d == "" else d)
                if lst:
                    pref = next((p for p in lst if basename(p, ".go") == basename(d)), None) or sorted(lst)[0]
                    return {"file": pref}
                return {"unresolved": True}
        if "." not in spec.split("/")[0]:
            return {"builtin": True}
        return {"external": "/".join(spec.split("/")[:3]), "eco": "go"}

    # ---- Rust ----
    crate_roots = sorted(("src" if d == "." else f"{d}/src" for d in dirs_with("Cargo.toml")), key=lambda r: -len(r))

    def resolve_rust(frm: str, imp: Obj) -> Obj:
        d = dirname(frm)
        stem = basename(frm, ".rs")
        if imp.get("kind") == "mod":
            base = d if stem in ("mod", "lib", "main") else f"{d}/{stem}"
            for c in (f"{base}/{imp['spec']}.rs", f"{base}/{imp['spec']}/mod.rs"):
                if c in file_set:
                    return {"file": c}
            return {"unresolved": True}
        segs = imp["spec"].split("::")
        if segs[0] == "crate":
            cr = next((r for r in crate_roots if frm.startswith(r + "/")), None)
            if not cr:
                return {"unresolved": True}
            rest = segs[1:21]
            for k in range(len(rest), 0, -1):
                b = f"{cr}/{'/'.join(rest[:k])}"
                for c in (b + ".rs", b + "/mod.rs"):
                    if c in file_set:
                        return {"file": c}
            return {"unresolved": True}
        if segs[0] in RUST_STD:
            return {"builtin": True}
        return {"external": segs[0], "eco": "cargo"}

    # ---- JVM ----
    jvm_index: dict[str, str] = {}
    for f in files:
        if f.get("pkg"):
            stem = re.sub(r"\.\w+\Z", "", basename(f["path"]), count=1, flags=re.A)
            jvm_index[f["pkg"] + "." + stem] = f["path"]

    def resolve_jvm(frm: str, spec: str) -> Obj:
        if spec in jvm_index:
            return {"file": jvm_index[spec]}
        if re.match(r"^(java|javax|kotlin|scala|jdk|sun)\.", spec):
            return {"builtin": True}
        parts = spec.split(".")[:20]
        for k in range(len(parts) - 1, 1, -1):
            if ".".join(parts[:k]) in jvm_index:
                return {"file": jvm_index[".".join(parts[:k])]}
        return {"external": ".".join(parts[: min(3, len(parts) - 1)]), "eco": "maven"}

    # ---- generic relative (C, Ruby, PHP, CSS) ----
    by_basename: dict[str, str | None] = {}
    for f in files:
        b = basename(f["path"])
        by_basename[b] = None if b in by_basename else f["path"]

    def resolve_relative(frm: str, spec: str, exts: list[str]) -> Obj:
        base = pnormalize(pjoin(dirname(frm), spec))
        for e in ["", *exts]:
            if base + e in file_set:
                return {"file": base + e}
        uniq = by_basename.get(basename(spec))
        if uniq:
            return {"file": uniq}
        return {"unresolved": True}

    def resolve(file: Obj, imp: Obj) -> Obj:
        lang = file.get("lang")
        path = file["path"]
        if lang in ("typescript", "javascript", "vue", "svelte", "astro"):
            return resolve_js(path, imp["spec"])
        if lang == "python":
            return resolve_py(path, imp, file.get("repo"))
        if lang == "go":
            return resolve_go(path, imp["spec"])
        if lang == "rust":
            return resolve_rust(path, imp)
        if lang in ("java", "kotlin", "scala", "groovy"):
            return resolve_jvm(path, imp["spec"])
        if lang == "ruby":
            return resolve_relative(path, imp["spec"], [".rb"])
        if lang == "php":
            return resolve_relative(path, imp["spec"], [".php"])
        if lang == "css":
            first = resolve_relative(path, imp["spec"], [".css", ".scss", ".sass", ".less"])
            if first.get("file"):
                return resolve_relative(path, imp["spec"], [".css", ".scss"])
            return resolve_relative(path, pjoin(dirname(imp["spec"]), "_" + basename(imp["spec"])), [".scss", ".sass"])
        return resolve_relative(path, imp["spec"], [])

    return resolve
