"""Shared helpers: file classification, git, codebase discovery, loose JSON, import-statement scanning.

Ported to Python from floorplan (https://github.com/haydenschmitty/floorplan), scripts/lib/common.mjs:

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

Globs (`compile_glob`) are used by `build`. Left out here: argument parsing, the
map-folder helpers and unattended mode. The scan never writes into the scanned repo.
"""

from __future__ import annotations

import json
import os
import posixpath
import re
import subprocess
from pathlib import Path
from typing import Any, Callable

# Floorplan's own output folder names: output, not code. Skipped when they hold a map.
MAP_DIR = "floorplan"
LEGACY_MAP_DIR = "show-code"


def to_posix(p: str) -> str:
    return p.replace("\\", "/")


def rel(frm: str, to: str) -> str:
    return to_posix(os.path.relpath(to, frm)) or "."


# ---------- file classification ----------

LANG_BY_EXT = {
    ".ts": "typescript", ".tsx": "typescript", ".mts": "typescript", ".cts": "typescript",
    ".js": "javascript", ".jsx": "javascript", ".mjs": "javascript", ".cjs": "javascript",
    ".vue": "vue", ".svelte": "svelte", ".astro": "astro",
    ".py": "python", ".pyi": "python",
    ".go": "go", ".rs": "rust", ".java": "java", ".kt": "kotlin", ".kts": "kotlin", ".scala": "scala",
    ".cs": "csharp", ".fs": "fsharp", ".rb": "ruby", ".php": "php", ".swift": "swift", ".dart": "dart",
    ".c": "c", ".h": "c", ".cc": "cpp", ".cpp": "cpp", ".cxx": "cpp", ".hpp": "cpp", ".hh": "cpp", ".m": "objc", ".mm": "objc",
    ".ex": "elixir", ".exs": "elixir", ".erl": "erlang", ".clj": "clojure", ".lua": "lua", ".r": "r", ".jl": "julia",
    ".zig": "zig", ".elm": "elm", ".hs": "haskell", ".ml": "ocaml", ".groovy": "groovy",
    ".sh": "shell", ".bash": "shell", ".zsh": "shell", ".ps1": "powershell", ".psm1": "powershell",
    ".sql": "sql", ".tf": "terraform", ".proto": "protobuf", ".graphql": "graphql", ".gql": "graphql",
    ".css": "css", ".scss": "css", ".sass": "css", ".less": "css",
    ".html": "html", ".htm": "html", ".ejs": "html", ".hbs": "html", ".jinja": "html", ".j2": "html", ".njk": "html",
}
CONFIG_EXT = {".json", ".yaml", ".yml", ".toml", ".ini", ".cfg", ".conf", ".xml", ".gradle", ".properties", ".env"}
CONFIG_NAMES = re.compile(r"^(dockerfile.*|makefile|procfile|justfile|\.env\..*|\.?[\w-]*rc|gemfile|rakefile|cargo\.toml|go\.mod|pyproject\.toml|setup\.cfg|requirements.*\.txt)\Z", re.I | re.A)
JSON_CONFIG = re.compile(r"^(package|tsconfig.*|jsconfig|composer|manifest|app|components|turbo|nx|lerna|angular|firebase|vercel|now|renovate|tslint|.?eslintrc|.?babelrc|.?prettierrc|.*.config|.*rc|settings|launch|tasks|deno|biome|project|workspace|devcontainer|cdk|serverless|appsettings.*|openapi|swagger).json\Z", re.I | re.A)
DOC_EXT = {".md", ".mdx", ".rst", ".adoc", ".txt"}
DATA_EXT = {".csv", ".tsv", ".jsonl", ".ndjson", ".parquet", ".sqlite", ".db", ".xlsx", ".xls", ".avro"}
ASSET_EXT = {
    ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".webp", ".avif", ".bmp", ".woff", ".woff2", ".ttf", ".otf", ".eot",
    ".mp3", ".mp4", ".wav", ".webm", ".mov", ".pdf", ".zip", ".gz", ".tar", ".tgz", ".7z", ".jar", ".wasm", ".exe", ".dll", ".so", ".dylib", ".bin",
}
LOCK_NAMES = re.compile(r"^(package-lock\.json|yarn\.lock|pnpm-lock\.yaml|bun\.lockb|poetry\.lock|pipfile\.lock|cargo\.lock|go\.sum|composer\.lock|gemfile\.lock|.*\.lock)\Z", re.I | re.A)
GENERATED = re.compile(r"(\.min\.(js|css)\Z|\.map\Z|\.tsbuildinfo\Z|\.pyc\Z|\.pyo\Z|\.class\Z|\.o\Z|(^|/)next-env\.d\.ts\Z)", re.I | re.A)

# Directories never worth scanning, even if a repo tracks them.
HARD_IGNORE_DIRS = {
    "node_modules", ".git", ".pnpm-store", ".yarn", "__pycache__", ".venv", "venv", "site-packages",
    ".tox", ".mypy_cache", ".pytest_cache", ".ruff_cache", ".next", ".nuxt", ".svelte-kit", ".turbo",
    ".parcel-cache", ".gradle", ".idea",
}
# Extra directories skipped when walking outside of git (where .gitignore can't help).
WALK_IGNORE_DIRS = HARD_IGNORE_DIRS | {"dist", "build", "out", "target", "coverage", ".cache", "vendor", "bin", "obj", "env", ".vscode", ".claude"}


def _splitext(base: str) -> str:
    """Node's path.extname: the last dot that is not the first character."""
    i = base.rfind(".")
    return "" if i <= 0 else base[i:]


def classify(rel_path: str, nbytes: int) -> tuple[str, str | None]:
    """(category, language) of a file by its path alone."""
    base = posixpath.basename(rel_path).lower()
    ext = _splitext(base)
    if GENERATED.search(rel_path):
        return "generated", None
    if LOCK_NAMES.match(base):
        return "lock", None
    if ext == ".log" or base.endswith(".log"):
        return "log", None
    if ext in ASSET_EXT:
        return "asset", None
    if ext in DATA_EXT:
        return "data", None
    if ext in LANG_BY_EXT:
        if ext == ".svg":
            return "asset", None
        return "code", LANG_BY_EXT[ext]
    if ext == ".json" and (nbytes > 100_000 or not JSON_CONFIG.match(base)):
        return "data", None
    if ext in CONFIG_EXT or CONFIG_NAMES.match(base):
        return "config", ext[1:] if ext else base
    if ext in DOC_EXT:
        return "docs", None
    return "other", None


# ---------- git ----------


def git_run(cwd: str, args: list[str]) -> tuple[str | None, str | None]:
    """(output, None) or (None, a plain reason it failed). Never takes optional locks, and never runs a
    filesystem-monitor hook from the scanned repo's own config (core.fsmonitor), so the repo is only read."""
    cmd = ["git", "--no-optional-locks", "-c", "core.fsmonitor=false", "-C", cwd, *args]
    try:
        done = subprocess.run(cmd, capture_output=True, check=False, stdin=subprocess.DEVNULL, timeout=300)
    except FileNotFoundError:
        return None, "git is not installed, or not on PATH"
    except subprocess.TimeoutExpired:
        return None, "git took too long"
    if done.returncode != 0:
        said = [ln.strip() for ln in done.stderr.decode("utf8", "replace").split("\n") if ln.strip()]
        found = next((ln for ln in said if re.match(r"^(fatal|error):", ln)), None)
        return None, found or (said[0] if said else f"git exited with {done.returncode}")
    return done.stdout.decode("utf8", "replace").rstrip(), None


def git(cwd: str, args: list[str]) -> str | None:
    return git_run(cwd, args)[0]


def explain_git_error(error: str | None, directory: str) -> str:
    error = error or ""
    if re.search(r"not installed|not on PATH", error):
        return "git is not installed here, or not on PATH. Install git, then scan again."
    if re.search(r"dubious ownership|safe\.directory", error):
        return (f'git refuses this checkout because a different user owns the folder ("dubious ownership"). '
                f'Mark it safe, then scan again: git config --global --add safe.directory "{to_posix(directory)}"')
    return f"git could not read this repo ({error})."


def git_info(directory: str) -> dict[str, Any]:
    head = git(directory, ["rev-parse", "HEAD"])
    branch = git(directory, ["rev-parse", "--abbrev-ref", "HEAD"])
    remote = git(directory, ["config", "--get", "remote.origin.url"])
    return {"head": head, "branch": branch, "remote": re.sub(r"//[^@/]+@", "//", remote, count=1) if remote else None}


def list_git_files(directory: str) -> tuple[list[str] | None, str | None]:
    """Files git considers part of the repo: tracked plus untracked-but-not-ignored. (files, error)."""
    out, error = git_run(directory, ["ls-files", "-co", "--exclude-standard", "-z"])
    if out is None:
        return None, error
    seen: dict[str, None] = {}
    for f in out.split("\0"):
        if f:
            seen[to_posix(f)] = None
    return list(seen), None


def _worktree_main(directory: str) -> str | None:
    """If dir/.git is a file pointing into another repo's worktrees/, that repo's working dir."""
    dotgit = os.path.join(directory, ".git")
    if not os.path.isfile(dotgit):
        return None
    try:
        text = Path(dotgit).read_text(encoding="utf8", errors="replace")
    except OSError:
        return None
    m = re.search(r"gitdir:\s*(.+)", text)
    if not m:
        return None
    gitdir = to_posix(os.path.abspath(os.path.join(directory, m.group(1).strip())))
    idx = gitdir.rfind("/.git/worktrees/")
    if idx == -1:
        return None  # a submodule or other indirection: a normal repo
    return os.path.abspath(gitdir[:idx])


# ---------- map folders (ours or an old one are output, not code) ----------


def is_map_dir(d: str) -> bool:
    return any(os.path.exists(os.path.join(d, f)) for f in ("architecture.json", "plan.json", "graph.json", ".cache"))


# ---------- discovery ----------


def discover(root: str, include_worktrees: bool = False, max_loose_files: int = 5000) -> dict[str, Any]:
    """Walk the codebase root and find every git repo in it. Repos are not descended into (git covers them).
    Loose files outside any repo are collected too. Linked worktrees of a repo that is itself in the codebase
    are skipped as duplicates."""
    repos: list[dict[str, Any]] = []
    loose: list[str] = []
    skipped: list[dict[str, str]] = []

    def walk(directory: str, depth: int) -> None:
        if os.path.exists(os.path.join(directory, ".git")):
            repos.append({"abs": directory, "path": rel(root, directory), "worktreeOf": _worktree_main(directory)})
            return
        if depth > 8:
            return
        try:
            entries = list(os.scandir(directory))
        except OSError:
            return
        if sum(1 for e in entries if e.is_file(follow_symlinks=False)) > 500:
            skipped.append({"path": rel(root, directory), "reason": "over 500 files outside git (data dump?)"})
            return
        for e in entries:
            if e.is_symlink():
                continue
            if e.is_dir(follow_symlinks=False):
                if e.name in WALK_IGNORE_DIRS or (e.name.startswith(".") and e.name != ".github"):
                    if e.name not in (".git", "node_modules", "__pycache__"):
                        skipped.append({"path": rel(root, e.path), "reason": "ignored directory"})
                    continue
                walk(e.path, depth + 1)
            elif e.is_file(follow_symlinks=False):
                if len(loose) < max_loose_files:
                    loose.append(rel(root, e.path))

    walk(root, 0)

    def norm(p: str) -> str:
        return to_posix(os.path.abspath(p)).lower()

    primary = {norm(r["abs"]) for r in repos if not r["worktreeOf"]}
    seen_mains: set[str] = set()
    kept: list[dict[str, Any]] = []
    for r in repos:
        if r["worktreeOf"] and not include_worktrees and r["abs"] != root:
            main = norm(r["worktreeOf"])
            if main in primary:
                skipped.append({"path": r["path"], "reason": f"worktree of {rel(root, r['worktreeOf'])}"})
                continue
            if main in seen_mains:
                skipped.append({"path": r["path"], "reason": f"another worktree of {r['worktreeOf']}"})
                continue
            seen_mains.add(main)
        kept.append(r)
    return {"repos": kept, "loose": loose, "skipped": skipped}


# ---------- loose JSON ----------


def strip_json_comments(text: str) -> str:
    """JSON with comments and trailing commas (tsconfig.json, jsconfig.json...) as plain JSON text, in one pass:
    strings are kept as they are, comments and the commas before a closing } or ] are dropped. An unclosed
    comment runs to the end, as it would for the tools that read these files."""
    out: list[str] = []
    i = start = 0
    last_comma = -1
    n = len(text)

    def flush(to: int) -> None:
        if to > start:
            out.append(text[start:to])

    while i < n:
        c = text[i]
        if c == '"':  # a string: copy through its closing quote
            i += 1
            while i < n:
                d = text[i]
                if d == "\\":
                    i += 2
                elif d == '"':
                    i += 1
                    break
                else:
                    i += 1
            last_comma = -1
        elif c == "/" and text[i + 1 : i + 2] == "*":
            flush(i)
            e = text.find("*/", i + 2)
            i = n if e < 0 else e + 2
            start = i
        elif c == "/" and text[i + 1 : i + 2] == "/":
            flush(i)
            e = text.find("\n", i + 2)
            i = n if e < 0 else e
            start = i
        elif c == ",":
            flush(i)
            last_comma = len(out)
            out.append(",")
            i += 1
            start = i
        elif c in "}]":
            if last_comma >= 0:
                out[last_comma] = ""
            last_comma = -1
            i += 1
        else:
            if c not in " \t\n\r":
                last_comma = -1
            i += 1
    flush(n)
    return "".join(out)


MAX_CONFIG_BYTES = 1024 * 1024


class JsonLoose:
    """read_json_loose, with the list of config files it left unread because of their size."""

    def __init__(self) -> None:
        self.skipped: list[dict[str, Any]] = []

    def __call__(self, file: str) -> Any:
        try:
            nbytes = os.path.getsize(file)
            if nbytes > MAX_CONFIG_BYTES:
                self.skipped.append({"path": file, "bytes": nbytes})
                return None
            text = Path(file).read_text(encoding="utf8", errors="replace").lstrip("﻿")
            return json.loads(strip_json_comments(text))
        except (OSError, ValueError):
            return None


# ---------- scanning helpers ----------


def forward_index_of(s: str, ch: str) -> Callable[[int], int]:
    """s.find(ch, start) for searches that start further along the text each time, as a scan from top to
    bottom does: an answer still ahead of the next start is the answer again, so all the searches together
    read the text once. A start behind the last one searches afresh."""
    state: dict[str, Any] = {"from0": float("inf"), "found": -1}

    def find(start: int) -> int:
        if start >= state["from0"] and (state["found"] < 0 or state["found"] >= start):
            return int(state["found"])
        state["from0"] = start
        state["found"] = s.find(ch, start)
        return int(state["found"])

    return find


_SPACE = re.compile(r"\s")


def _is_space(c: str) -> bool:
    return bool(c) and _SPACE.match(c) is not None


def import_statements(code: str, head: re.Pattern[str], spaced: bool = True) -> list[dict[str, Any]]:
    """`import ... from '...'` statements as [{index, clause, spec, end}], in time linear in the text's length
    however long their lists of names are. One starts where `head` (a pattern) matches, and the word import
    must end the match. Its clause runs from there to the first ' " or ; and must end in `from` right before
    a quote; the quoted module name follows. `spaced`: `from` has whitespace on both sides and the name stays
    on one line. A statement that starts inside the one before it is skipped."""
    out: list[dict[str, Any]] = []
    nexts = [forward_index_of(code, ch) for ch in ("'", '"', ";")]
    n = len(code)

    def tail(stop: int) -> dict[str, Any] | None:
        if code[stop] == ";":
            return None
        e = stop + 1
        while e < n and code[e] != '"' and code[e] != "'" and (not spaced or code[e] != "\n"):
            e += 1
        if e == stop + 1 or e >= n or code[e] == "\n":
            return None
        s = stop
        while s > 0 and _is_space(code[s - 1]):
            s -= 1
        if (spaced and s == stop) or s < 4 or code[s - 4 : s] != "from":
            return None
        t = s - 4
        while t > 0 and _is_space(code[t - 1]):
            t -= 1
        if spaced and t == s - 4:
            return None
        return {"clauseEnd": t, "spec": code[stop + 1 : e], "end": e + 1}

    end = 0
    memo_at = -1
    memo: dict[str, Any] | None = None
    for h in head.finditer(code):
        if h.start() < end:
            continue
        p = h.end()
        if not _is_space(code[p : p + 1]):
            continue
        while p < n and _is_space(code[p]):
            p += 1
        if code[p : p + 1] == "(":
            continue  # a dynamic import, which loads a module when it runs
        stop = -1
        for f in nexts:
            i = f(p)
            if i >= 0 and (stop < 0 or i < stop):
                stop = i
        if stop < 0:
            break
        if stop != memo_at:
            memo_at = stop
            memo = tail(stop)
        if not memo or memo["clauseEnd"] <= p:
            continue
        out.append({"index": h.start(), "clause": code[p : memo["clauseEnd"]], "spec": memo["spec"], "end": memo["end"]})
        end = memo["end"]
    return out


def fmt_num(n: int) -> str:
    if n >= 10000:
        return f"{round(n / 1000)}k"
    if n >= 1000:
        return f"{n / 1000:.1f}k"
    return str(n)


# ---------- globs ----------

_GLOB_CHARS = re.compile(r"[*?{\[]")
_NEXT_SEG = re.compile(r"^\[\[?(\.\.\.)?[A-Za-z_$][\w$-]*\]\]?\Z", re.A)


def glob_to_regexp(glob: str) -> re.Pattern[str]:
    g = to_posix(glob)
    g = re.sub(r"^\./", "", g)
    g = re.sub(r"/$", "", g)
    out = ""
    braces = 0
    i = 0
    n = len(g)
    while i < n:
        c = g[i]
        if c == "*":
            if g[i + 1 : i + 2] == "*":
                at_start = i == 0 or g[i - 1] == "/"
                at_end = i + 2 == n or g[i + 2] == "/"
                if at_start and at_end:
                    if i + 2 == n:
                        out += ".*"
                        i += 2
                    else:
                        out += "(?:.*/)?"
                        i += 3
                    continue
                out += ".*"
                i += 2
                continue
            out += "[^/]*"
            i += 1
            continue
        if c == "?":
            out += "[^/]"
            i += 1
            continue
        if c == "{":
            braces += 1
            out += "(?:"
            i += 1
            continue
        if c == "}" and braces:
            braces -= 1
            out += ")"
            i += 1
            continue
        if c == "," and braces:
            out += "|"
            i += 1
            continue
        # a whole segment like [id], [...slug] or [[...slug]] is a folder name (Next.js, SvelteKit), not a character class
        if c == "[" and (i == 0 or g[i - 1] == "/"):
            slash = g.find("/", i)
            end = n if slash < 0 else slash
            seg = g[i:end]
            if _NEXT_SEG.match(seg):
                out += re.sub(r"[.\[\]$\\]", lambda m: "\\" + m.group(0), seg)
                i = end
                continue
        if c == "[":
            j = g.find("]", i + 1)
            if j > i:
                inner = re.sub(r"^!", "^", g[i + 1 : j]).replace("\\", "\\\\")
                out += "[" + inner + "]"
                i = j + 1
                continue
        out += re.sub(r"[.+^$()|\\\]]", lambda m: "\\" + m.group(0), c)
        i += 1
    return re.compile("^" + out + r"\Z")


class Glob:
    """A compiled glob: `.test(path)`, `.glob` (as written) and `.specificity` (longer literal prefix wins)."""

    def __init__(self, glob: str, specificity: int, test: Callable[[str], bool]) -> None:
        self.glob = glob
        self.specificity = specificity
        self.test = test


def compile_glob(glob: str) -> Glob:
    """Compile a glob. A pattern with no wildcards also matches everything under it as a directory."""
    g = re.sub(r"/$", "", re.sub(r"^\./", "", to_posix(glob)))
    literal_prefix = _GLOB_CHARS.split(g)[0]
    if not _GLOB_CHARS.search(g):
        return Glob(glob, len(g), lambda p: p == g or p.startswith(g + "/"))
    # A glob that names directories (src/components/{a,b}) also matches everything beneath them.
    r = glob_to_regexp(g)
    under = glob_to_regexp(g + "/**")
    return Glob(glob, len(literal_prefix), lambda p: bool(r.match(p)) or bool(under.match(p)))
