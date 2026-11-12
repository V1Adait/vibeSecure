"""Per-language, regex-based extraction of imports, exported symbols, HTTP routes and HTTP calls.

Ported to Python from floorplan (https://github.com/haydenschmitty/floorplan), scripts/lib/extract.mjs:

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

Deliberately approximate, as in the original: text and patterns, good enough to draw the map, cheap enough
to run on any repo. An edge from it is a hint for a reader, never evidence for a finding.

Translation notes: every pattern is compiled with re.ASCII (JavaScript's \\w and \\b are ASCII), `$` without
a multiline flag is written \\Z (Python's would also match before a final newline), and JavaScript's `.`
(which stops at \\r too) is written DOT. Results are plain dicts with the same keys as floorplan's scan.json.
"""

from __future__ import annotations

import re
from bisect import bisect_right
from typing import Any, Callable

from vibesecure.l1.fpscan.common import forward_index_of, import_statements

A = re.A
AM = re.A | re.M
# JavaScript's multiline `$` also matches before a carriage return (Python's only before a newline),
# which CRLF files need
EOL = r"(?=[\r\n\u2028\u2029]|\Z)"
DOT = "[^\\n\\r\\u2028\\u2029]"  # JavaScript's `.`

Obj = dict[str, Any]
LineAt = Callable[[int], int]


def line_index(src: str) -> LineAt:
    starts = [0]
    pos = src.find("\n")
    while pos >= 0:
        starts.append(pos + 1)
        pos = src.find("\n", pos + 1)

    def at(offset: int) -> int:
        return bisect_right(starts, offset)  # 1-based line of the offset

    return at


def _blank(s: str) -> str:
    return re.sub(r"[^\n]", " ", s)


_CSTYLE_TOKEN = re.compile(r"[\"'`]|/\*|//")


def strip_c_style(src: str) -> str:
    """Strip comments while keeping offsets (so line numbers stay right). Strings are stepped over, so a '/*'
    inside one (app.use('/api/*', cors())) doesn't start a comment that swallows the code after it."""
    out: list[str] = []
    n = len(src)
    copied = 0  # src[:copied] is already in out
    i = 0
    while True:
        m = _CSTYLE_TOKEN.search(src, i)
        if not m:
            break
        i = m.start()
        c = src[i]
        if c in "\"'`":
            # quotes end at the line's end, backticks can span lines
            j = i + 1
            while j < n and src[j] != c and (c == "`" or src[j] != "\n"):
                j += 2 if src[j] == "\\" else 1
            i = j + 1
            continue
        end = -1
        if c == "/" and src[i + 1 : i + 2] == "*":
            end = src.find("*/", i + 2)
            end = n if end < 0 else end + 2
        elif c == "/" and src[i + 1 : i + 2] == "/" and not (i > 0 and src[i - 1] in ":\\"):
            end = src.find("\n", i)
            if end < 0:
                end = n
        if end >= 0:
            out.append(src[copied:i])
            out.append(_blank(src[i:end]))
            copied = i = end
            continue
        i += 1
    out.append(src[copied:])
    return "".join(out)


_HASH_COMMENT = re.compile(r"(^|\s)#[^\n]*", A)


def strip_hash(src: str) -> str:
    return _HASH_COMMENT.sub(lambda m: m.group(1) + _blank(m.group(0)[len(m.group(1)) :]), src)


# ---------- route tables keyed by "METHOD /path" ----------

# Servers without a framework often keep their endpoints in a lookup keyed by method and path, and a
# dispatcher picks the handler: { "GET /api/orders": listOrders } in JS, or { "POST /v1/claim": claim_draft }
# in Python. There's no app.get(...) to find, so these keys are the endpoints. A value counts when it names a
# function, is a short inline function that calls one, or wraps one. A file needs two such entries.
TABLE_KEY = re.compile(r"^[ \t]*[\"'`](GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS|ANY|ALL)[ \t]+(/[^\"'`\s]*)[\"'`][ \t]*:[ \t]*([^\n]*)", AM)
NOT_A_HANDLER = re.compile(r"^(?:[A-Z][A-Z0-9_]*|true|false|null|undefined|None|True|False|await|new|return|lambda|function|async)\Z", A)
_REF = re.compile(r"^[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*\Z", A)
_INLINE = re.compile(r"^(?:lambda\b[^:]*:|(?:async\s+)?(?:\([^)]*\)|[A-Za-z_$][\w$]*)\s*=>|(?:async\s+)?function\b[^{]*\{)([\s\S]*)\Z", A)
_INLINE_CALL = re.compile(r"(?<![\w$.])([A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*)\s*\(", A)
_WRAP = re.compile(r"^[A-Za-z_$][\w$.]*\(\s*([A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*)\s*[,)]", A)


def _last(dotted: str) -> str:
    return dotted.split(".")[-1]


def table_handler(raw: str) -> Obj | None:
    v = re.sub(r",\s*\Z", "", raw.strip()).strip()
    if _REF.match(v):
        return None if NOT_A_HANDLER.match(_last(v)) else {"handler": _last(v)}
    inline = _INLINE.match(v)
    if inline:
        call = next((n for n in (_last(m.group(1)) for m in _INLINE_CALL.finditer(inline.group(1))) if not NOT_A_HANDLER.match(n)), None)
        return {"handler": call or None}
    wrap = _WRAP.match(v)
    if wrap and not NOT_A_HANDLER.match(_last(wrap.group(1))):
        return {"handler": _last(wrap.group(1))}
    return None  # a string, number, object, list, or a call on a constant: not a route table


def keyed_route_table(code: str, at: LineAt) -> list[Obj]:
    out: list[Obj] = []
    for m in TABLE_KEY.finditer(code):
        h = table_handler(m.group(3))
        if not h:
            continue
        method = "ANY" if m.group(1) == "ALL" else m.group(1)
        row: Obj = {"method": method, "path": m.group(2), "var": None, "line": at(m.start()), "framework": "table"}
        if h.get("handler"):
            row["handler"] = h["handler"]
        out.append(row)
    return out if len(out) >= 2 else []


# ---------- HTTP call literals ----------

HTTP_CONTEXT = re.compile(
    r"\b(fetch|axios|ky|got|request|requests|httpx|aiohttp|session|client|http|https|api|Api|API|endpoint|Endpoint|url|Url|URL|BASE|base)\b"
    r"|\.(get|post|put|patch|delete|head)\s*(<[^>]*>)?\s*\("
    r"|(?<![.\w$])(get|post|put|patch|delete)\s*\(\s*[rf]?[\"'`]/",
    A,
)
NAV_CONTEXT = re.compile(r"\b(router\.(push|replace|prefetch)|navigate|redirect|href|revalidatePath|pathname|Link|to=|location\.)\b|window\.location", A)
STR_LITERAL = re.compile(r"([\"'`])((?:\\.|(?!\1)[^\\\n])*)\1", A)
IGNORED_HOST = re.compile(r"^(localhost|127\.0\.0\.1|0\.0\.0\.0)(:\d+)?\Z|\.(test|example|invalid|local|localhost|internal)(:\d+)?\Z|(^|\.)example\.(com|org|net)\Z", A)
FILE_EXT_TAIL = re.compile(r"\.(png|jpe?g|gif|svg|ico|webp|css|js|mjs|ts|tsx|json|html?|txt|md|pdf|csv|xml|woff2?|ttf|map)\Z", A | re.I)
_CLOUDFN = re.compile(r"^https?://[^/\s]*\.cloudfunctions\.net(/.*)\Z", A | re.I)
_ABS = re.compile(r"^https?://([^/${}\s]+)(.*)\Z", A | re.I | re.S)
_LEAD_INTERP = re.compile(r"^(?:\$\{[^}]*\}|\{[^}]*\})+")
_TAIL_INTERP = re.compile(r"([A-Za-z0-9_\-])(?:\$\{[^}]*\}|\{[^}]*\})+\Z")
_PATH_OK = re.compile(r"^/[\w\-.~%/*${}:@<>\[\]]*\Z", A)
_ANY_INTERP = re.compile(r"\$\{[^}]*\}|\{[^}]*\}")


def normalize_call_literal(raw: str) -> Obj | None:
    s = raw.strip()
    host: str | None = None
    # a Firebase function's own address is this app's backend, not an outside service
    fn = _CLOUDFN.match(s)
    if fn:
        s = fn.group(1)
    absolute = _ABS.match(s)
    if absolute:
        host = absolute.group(1).lower()
        s = absolute.group(2) or "/"
    s = _LEAD_INTERP.sub("", s)  # leading interpolations: ${API_BASE}/x, {BASE_URL}/x
    if not s.startswith("/"):
        return None
    s = re.split(r"[?#]", s)[0]
    s = _TAIL_INTERP.sub(r"\1", s)  # a query string interpolated onto the last segment
    if not _PATH_OK.match(s):
        return None
    if FILE_EXT_TAIL.search(s):
        return None
    if not re.search(r"[a-zA-Z]{2,}", _ANY_INTERP.sub("", s)):
        return {"host": host, "path": None} if host else None
    return {"host": host, "path": s}


def flatten_templates(line: str) -> str:
    """Collapse every ${...} inside template literals to ${x}, counting braces, so nested templates like
    `/orders${q ? `?${q}` : ''}` read as one literal "/orders${x}" instead of breaking at the inner backtick."""
    if "`" not in line:
        return line  # nothing to collapse (and the escape handling below copies everything else unchanged)
    out: list[str] = []
    in_tpl = False
    i = 0
    n = len(line)
    while i < n:
        c = line[i]
        if c == "\\":
            out.append(c + line[i + 1 : i + 2])
            i += 2
            continue
        if c == "`":
            in_tpl = not in_tpl
            out.append(c)
            i += 1
            continue
        if in_tpl and c == "$" and line[i + 1 : i + 2] == "{":
            depth, j = 1, i + 2
            while j < n and depth:
                if line[j] == "{":
                    depth += 1
                elif line[j] == "}":
                    depth -= 1
                j += 1
            out.append("${x}")
            i = j
            continue
        out.append(c)
        i += 1
    return "".join(out)


# `api.post(...)`, or a bare helper imported from an API client: `post("/orders", ...)`
METHOD_CALL = re.compile(r"(?:\.|(?<![\w$])(?=(?:get|post|put|patch|delete)\s*\(\s*[rf]?[\"'`]/))(get|post|put|patch|delete)\s*(?:<[^>]*>)?\s*\(", A | re.I)
METHOD_OPT = re.compile(r"method\s*[:=]\s*[\"'`](\w+)", A | re.I)
# `const url = ...`, `url = f"..."`, `this.endpoint = ...`: a URL kept in a variable for the call below
ASSIGN = re.compile(r"(?:\b(?:const|let|var)\s+|^\s*(?:self\.|this\.)?)([A-Za-z_$][\w$]*)\s*(?::\s*[\w<>\[\]|. ]+?\s*)?=(?![=>])", A)


def variable_use(lines: list[str], i: int, name: str) -> Obj | None:
    """Where a variable is passed to an HTTP call within the next few lines, and with which method."""
    use = re.compile(
        r"(?:\.(get|post|put|patch|delete|head|request)\s*(?:<[^>]*>)?\s*\(|\b(?:fetch|axios|ky|got|request|urlopen)\s*\(|\brequests\.(get|post|put|patch|delete)\s*\()\s*"
        + re.escape(name)
        + r"\b",
        A | re.I,
    )
    for j in range(i + 1, min(len(lines), i + 10)):
        if len(lines[j]) > 500:
            continue  # as in extract_calls: long lines are minified code or data
        m = use.search(lines[j])
        if not m:
            continue
        verb = (m.group(1) if m.group(1) and m.group(1).lower() != "request" else m.group(2)) or ""
        if not verb:
            opt = METHOD_OPT.search(" ".join(lines[j : j + 4]))
            verb = opt.group(1) if opt else ""
        return {"method": verb.upper() or None}
    return None


def extract_calls(src: str, skip: re.Pattern[str] | None = None) -> tuple[list[Obj], list[Obj]]:
    calls: list[Obj] = []
    hosts: list[Obj] = []
    lines = src.split("\n")
    for i, raw in enumerate(lines):
        line = flatten_templates(raw)
        if len(line) > 500 or NAV_CONTEXT.search(line):
            continue
        if skip and skip.search(line):
            continue
        # a URL assigned to a variable counts when an HTTP call below uses that variable
        am = ASSIGN.search(line)
        use = variable_use(lines, i, am.group(1)) if am else None
        if not HTTP_CONTEXT.search(line) and not use:
            continue
        mc = METHOD_CALL.search(line)
        mo = None if mc else METHOD_OPT.search(line)
        method = ((mc.group(1) if mc else None) or (mo.group(1) if mo else None) or (use["method"] if use else None) or "").upper() or None
        for m in STR_LITERAL.finditer(line):
            n = normalize_call_literal(m.group(2))
            if not n:
                continue
            line_no = i + 1
            host = n["host"]
            if host and not IGNORED_HOST.search(host) and "${" not in host and "{" not in host:
                hosts.append({"host": host, "line": line_no})
            if n["path"] and not host:
                calls.append({"path": n["path"], "method": method, "line": line_no})
    return calls, hosts


# ---------- JS / TS ----------


def parse_import_clause(clause: str) -> Obj:
    """Imported names plus their local bindings: `import users, { a as b } from` -> locals {users: 'default', b: 'a'}."""
    names: list[str] = []
    locals_: dict[str, str] = {}
    c = re.sub(r"^type\s+", "", clause, count=1).strip()
    brace = re.search(r"\{([^}]*)\}", c)
    if brace:
        for part in brace.group(1).split(","):
            segs = [s.strip() for s in re.split(r"\s+as\s+", re.sub(r"^type\s+", "", part.strip(), count=1))]
            orig = segs[0]
            alias = segs[1] if len(segs) > 1 else None
            if orig:
                names.append(orig)
                locals_[alias or orig] = orig
    head = re.sub(r",", " ", re.sub(r"\{[^}]*\}", "", c, count=1)).strip()
    ns = re.search(r"\*\s+as\s+([A-Za-z_$][\w$]*)", head, A)
    if ns:
        locals_[ns.group(1)] = "*"
    d = re.match(r"([A-Za-z_$][\w$]*)", head, A)
    if d and d.group(1) != "as":
        names.append("default")
        locals_[d.group(1)] = "default"
    return {"names": names, "locals": locals_}


_EXPORT_HEAD = re.compile(r"\bexport\s+(?:type\s+)?(?=[*{])", A)
_STAR_FROM = re.compile(r"(\*(?:\s+as\s+\w+)?)\s+from\s+[\"']([^\"'\n]+)[\"']", A)
_FROM = re.compile(r"\s+from\s+[\"']([^\"'\n]+)[\"']", A)


def reexports(code: str) -> list[Obj]:
    """`export * from '...'`, `export * as ns from '...'` and `export { ... } from '...'` (also `export type`)."""
    out: list[Obj] = []
    next_close = forward_index_of(code, "}")
    end = 0
    memo_at = -1
    memo: Obj | None = None
    for h in _EXPORT_HEAD.finditer(code):
        if h.start() < end:
            continue
        p = h.end()
        if code[p : p + 1] == "*":
            m = _STAR_FROM.match(code, p)
            if m:
                out.append({"index": h.start(), "what": m.group(1), "spec": m.group(2)})
                end = m.end()
            continue
        close = next_close(p)
        if close < 0:
            break
        # lists that start further back but end at the same "}" share what follows it
        if close != memo_at:
            memo_at = close
            m = _FROM.match(code, close + 1)
            memo = {"spec": m.group(1), "end": m.end()} if m else None
        if not memo:
            continue
        out.append({"index": h.start(), "what": code[p : close + 1], "spec": memo["spec"], "end": memo["end"]})
        end = memo["end"]
    return out


def require_binding(code: str, i: int, floor: int) -> str | None:
    """The name or { ... } a require() at `i` is assigned to, as in
    /(?:const|let|var)\\s+(\\{[^}]*\\}|[A-Za-z_$][\\w$]*)\\s*=\\s*(?:await\\s+)?$/ on the text from `floor` up to it."""

    def space(k: int) -> bool:
        return k > floor and code[k - 1].isspace()

    def keyword_before(k: int) -> bool:  # `const`, `let` or `var`, then whitespace, end at k
        v = k
        while space(v):
            v -= 1
        return v < k and ((v - 5 >= floor and code[v - 5 : v] == "const") or (v - 3 >= floor and code[v - 3 : v] in ("let", "var")))

    k = i
    while space(k):
        k -= 1
    if k < i and k - 5 >= floor and code[k - 5 : k] == "await":
        k -= 5
        while space(k):
            k -= 1
    if k <= floor or code[k - 1] != "=":
        return None
    b = k - 1
    while space(b):
        b -= 1
    if b > floor and code[b - 1] == "}":
        # the first "{" after the "}" before this one that follows const, let or var
        opens: list[int] = []
        j = b - 2
        while j >= floor and code[j] != "}":
            if code[j] == "{":
                opens.append(j)
            j -= 1
        for o in reversed(opens):
            if keyword_before(o):
                return code[o:b]
        return None
    w = b
    while w > floor and re.match(r"[\w$]", code[w - 1], A):
        w -= 1
    return code[w:b] if w < b and re.match(r"[A-Za-z_$]", code[w], A) and keyword_before(w) else None


_IMPORT_HEAD = re.compile(r"(?:^|[;\n}])[ \t]*import\b(?=\s)", A)
_IMPORT_BARE = re.compile(r"(?:^|[;\n])[ \t]*import\s+[\"']([^\"'\n]+)[\"']", A)
_REQUIRE = re.compile(r"\brequire\(\s*[\"']([^\"'\n]+)[\"']\s*\)", A)
_IMPORT_DYN = re.compile(r"\bimport\(\s*[\"']([^\"'\n]+)[\"']\s*\)", A)
_EXPORT_DECL = re.compile(r"^[ \t]*export\s+(default\s+)?(?:declare\s+)?(?:abstract\s+)?(?:async\s+)?(function\*?|class|const|let|var|interface|type|enum)\s+([A-Za-z_$][\w$]*)", AM)
_EXPORT_DEFAULT = re.compile(r"^[ \t]*export\s+default\s+([A-Za-z_$][\w$]*)\s*;?\s*" + EOL, AM)
_EXPORT_LIST = re.compile(r"^[ \t]*export\s*\{([^}]*)\}\s*;?\s*" + EOL, AM)
_MODULE_EXPORTS = re.compile(r"^[ \t]*module\.exports\s*=\s*([A-Za-z_$][\w$]*)?", AM)
_JS_ROUTE = re.compile(r"(?<![\w$])([A-Za-z_$][\w$]*)\.(get|post|put|patch|delete|all|options|head)\(\s*[\"'`](/[^\"'`]*)[\"'`]", A)
_JS_ROUTER_VAR = re.compile(r"^(app|server|fastify|hono|routes?|[a-z]*Router|router)\Z", A)
_JS_MOUNT = re.compile(r"(?<![\w$])([A-Za-z_$][\w$]*)\.(use|route)\(\s*[\"'`](/[^\"'`]*)[\"'`]\s*,([^\n;]*)", A)
# (the original's pattern here reads [w$.], a typo for \w, which only lets the letter w through; kept as is so
# the same mounts get the same middleware names)
_MW_NAME = re.compile(r"^[A-Za-z_$][w$.]*\Z", A)
_ARG_NAME = re.compile(r"^[A-Za-z_$][\w$.]*\Z", A)
_REGISTER = re.compile(r"\.register\(\s*(?:await\s+)?(?:(?:import|require)\(\s*[\"']([^\"'\n]+)[\"']\s*\)|([A-Za-z_$][\w$]*))\s*(?:,\s*\{([^{}]*)\}\s*)?\)", A)
_NEXT_APP = re.compile(r"(?:^|/)(?:src/)?app/(.*?)/?route\.(?:t|j)sx?\Z", A)
_NEXT_PAGES = re.compile(r"(?:^|/)(?:src/)?pages/(api/.*?)(?:/index)?\.(?:t|j)sx?\Z", A)
_NEXT_METHOD = re.compile(r"export\s+(?:async\s+)?(?:function|const)\s+(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\b", A)
_SERVER_LINE = re.compile(
    r"\b\w+\.(use|route)\(\s*[\"'`]/|\b(?:app|server|fastify|hono|routes?|router|[a-z]+Router)\.(?:get|post|put|patch|delete|all|options|head)\(\s*[\"'`]/|\bprefix\s*:\s*[\"'`]/",
    A,
)


def extract_js(src: str, file_path: str) -> Obj:
    code = strip_c_style(src)
    at = line_index(code)
    imports: list[Obj] = []
    # (a list of names has no length limit: generated API clients import and re-export thousands of
    # characters of them, so the end of a list is found by reading forward once)
    for s in import_statements(code, _IMPORT_HEAD):
        imports.append({"spec": s["spec"], **parse_import_clause(s["clause"]), "line": at(s["index"])})
    for m in _IMPORT_BARE.finditer(code):
        imports.append({"spec": m.group(1), "names": [], "line": at(m.start())})
    for r in reexports(code):
        # `export { a as b } from` -> exported { b: 'a' }, the names this file passes on
        clause = parse_import_clause(r["what"]) if r["what"].startswith("{") else None
        row: Obj = {"spec": r["spec"], "names": clause["names"] if clause else []}
        if clause:
            row["exported"] = clause["locals"]
        row["line"] = at(r["index"])
        row["reexport"] = True
        imports.append(row)
    line_start = read = prev_end = 0
    for m in _REQUIRE.finditer(code):
        # `const usersRouter = require('./users')` / `const { a, b: c } = require(...)` bind local names
        while read < m.start():
            if code[read] == "\n":
                line_start = read + 1
            read += 1
        bind = require_binding(code, m.start(), max(line_start, prev_end))
        prev_end = m.end()
        locals_: dict[str, str] = {}
        if bind and bind.startswith("{"):
            for part in bind[1:-1].split(","):
                segs = re.split(r"\s*:\s*", part.strip())
                orig = segs[0]
                alias = segs[1] if len(segs) > 1 else None
                if orig:
                    locals_[(alias or orig).strip()] = orig.strip()
        elif bind:
            locals_[bind] = "default"
        imports.append({"spec": m.group(1), "names": list(locals_.values()), "locals": locals_, "line": at(m.start())})
    for m in _IMPORT_DYN.finditer(code):
        imports.append({"spec": m.group(1), "names": [], "line": at(m.start()), "dynamic": True})

    symbols: list[Obj] = []
    seen: set[str] = set()

    def add_sym(name: str, kind: str, idx: int, is_default: bool) -> None:
        key = name + ("#d" if is_default else "")
        if key in seen:
            return
        seen.add(key)
        sym: Obj = {"name": name, "kind": kind, "line": at(idx)}
        if is_default:
            sym["default"] = True
        symbols.append(sym)

    for m in _EXPORT_DECL.finditer(code):
        kind = "function" if m.group(2).startswith("function") else "const" if m.group(2) in ("const", "let", "var") else m.group(2)
        add_sym(m.group(3), kind, m.start(), bool(m.group(1)))
    for m in _EXPORT_DEFAULT.finditer(code):
        if m.group(1) not in ("function", "class", "async"):
            add_sym(m.group(1), "default", m.start(), True)
    for m in _EXPORT_LIST.finditer(code):
        for part in m.group(1).split(","):
            segs = re.split(r"\s+as\s+", part.strip())
            orig = segs[0]
            alias = segs[1] if len(segs) > 1 else None
            if orig:
                add_sym((alias or orig).strip(), "export", m.start(), (alias or "").strip() == "default")
    # Next.js route handlers / module exports
    for m in _MODULE_EXPORTS.finditer(code):
        add_sym(m.group(1) or "module.exports", "default", m.start(), True)

    # Express / Koa / Hono style routes and mounts
    routes: list[Obj] = []
    mounts: list[Obj] = []
    for m in _JS_ROUTE.finditer(code):
        if not _JS_ROUTER_VAR.match(m.group(1)):
            continue
        routes.append({"method": m.group(2).upper(), "path": m.group(3), "var": m.group(1), "line": at(m.start())})
    for m in _JS_MOUNT.finditer(code):
        rest = m.group(4)
        req = re.search(r"require\(\s*[\"']([^\"']+)[\"']\s*\)", rest, A)
        mw = [s.strip().split(".")[-1] for s in rest.split(",") if _MW_NAME.match(s.strip())]
        if req:
            row = {"prefix": m.group(3), "spec": req.group(1), "line": at(m.start())}
            if mw:
                row["mw"] = mw
            mounts.append(row)
            continue
        args = [s.strip() for s in re.sub(r"\)\s*\Z", "", rest).split(",") if _ARG_NAME.match(s.strip())]
        if args:
            row = {"prefix": m.group(3), "var": args[-1], "line": at(m.start())}
            if len(args) > 1:
                row["mw"] = [s.split(".")[-1] for s in args[:-1]]
            mounts.append(row)
    imported_locals: set[str] | None = None  # the names this file imports, built when first needed
    # Fastify plugins: app.register(ticketRoutes, { prefix: '/api/tickets' }), or register(import('./x.js'), ...).
    # A plugin registered with no prefix still sits under its parent's, so it's a mount with an empty one.
    # Only an imported plugin counts: one defined in this file would put its prefix on every route here.
    for m in _REGISTER.finditer(code):
        opts = m.group(3) or ""
        pm = re.search(r"\bprefix\s*:\s*[\"'`](/[^\"'`$]*)[\"'`]", opts, A)
        if pm:
            prefix: str | None = pm.group(1)
        else:
            prefix = None if re.search(r"\bprefix\s*:", opts, A) else ""
        if prefix is None:
            continue
        if m.group(1):
            mounts.append({"prefix": prefix, "spec": m.group(1), "line": at(m.start())})
        else:
            if imported_locals is None:
                imported_locals = {k for i in imports for k in (i.get("locals") or {})}
            if m.group(2) in imported_locals:
                mounts.append({"prefix": prefix, "var": m.group(2), "line": at(m.start())})

    # Next.js app/pages API routes, derived from the file path
    nx = _NEXT_APP.search(file_path) or _NEXT_PAGES.search(file_path)
    if nx:
        p = "/" + "/".join(s for s in nx.group(1).split("/") if s and not re.match(r"^\(.*\)\Z", s) and not s.startswith("@"))
        methods = [m.group(1) for m in _NEXT_METHOD.finditer(code)]
        for method in methods or ["ANY"]:
            routes.append({"method": method, "path": p, "var": None, "line": 1, "framework": "next"})

    routes.extend(keyed_route_table(code, at))

    triggers = firebase_functions(code, at, routes, mounts) if "firebase-functions" in code else []

    # a mount's prefix (including Fastify's `prefix: '/api'` option, often on a line of its own) isn't a request
    calls, hosts = extract_calls(code, _SERVER_LINE)
    seen_call = {(c["line"], c["path"]) for c in calls}
    for c in wrapper_calls(code, at):
        if (c["line"], c["path"]) not in seen_call:
            calls.append(c)
    callables: Obj = callable_calls(code, at) if re.search(r"\bhttpsCallable\b", code, A) else {"calls": [], "wrappers": []}
    calls.extend(callables["calls"])
    out: Obj = {"imports": imports, "symbols": symbols, "routes": routes, "mounts": mounts, "calls": calls, "hosts": hosts}
    if triggers:
        out["triggers"] = triggers
    if callables["wrappers"]:
        out["callableWrappers"] = callables["wrappers"]
    return out


# ---------- Firebase Cloud Functions ----------

# `export const approveItem = onCall(...)`, `exports.sign = functions.region('eu').https.onRequest(...)`,
# `export const nightly = onSchedule('every day 03:00', ...)`: the exported name, the chain before the
# trigger (v1 style `functions.firestore.document('x')`), and the trigger itself
FIREBASE_FN = re.compile(
    r"(?:\bexport\s+(?:const|let|var)\s+|(?:^|[;\n])[ \t]*(?:const|let|var)\s+|\b(?:module\.)?exports\.)([A-Za-z_$][\w$]*)\s*(?::[^=\n]{0,300})?=\s*"
    r"((?:[A-Za-z_$][\w$]*(?:\([^()]*\))?\s*\.\s*)*)((?:on|before)[A-Z]\w*)\s*(?:<[^;]{0,300}?>)?\s*\(",
    A,
)
FIRST_STRING = re.compile(r"[\"'`]([^\"'`\n]{1,120})[\"'`]")
_FB_PROVIDER = re.compile(r"\b(pubsub|firestore|storage|auth|database|tasks|analytics|remoteConfig|testLab)\b", A)
_FB_V2 = re.compile(r"^(onSchedule|onDocument|onObject|onMessagePublished|onValue|onTaskDispatched|onCustomEventPublished|on\w*Alert|onTestMatrix|onConfigUpdated|before[A-Z])", A)
_FB_APP = re.compile(r"^\s*(?:\{[^{}]*\}\s*,\s*)?([A-Za-z_$][\w$]*)\s*\)", A)


def firebase_functions(code: str, at: LineAt, routes: list[Obj], mounts: list[Obj]) -> list[Obj]:
    """Callable and onRequest functions become endpoints named after their export (CALL /approveItem,
    ANY /signDocument); Firebase serves an Express app passed to onRequest under the function's name, so that
    becomes a mount. Every other trigger is a background job, returned for the scan summary."""
    triggers: list[Obj] = []
    for m in FIREBASE_FN.finditer(code):
        name, chain, on = m.group(1), m.group(2), m.group(3)
        line = at(m.start() + m.group(0).index(name))
        args = code[m.end() : m.end() + 300]
        if on in ("onCall", "onCallGenkit", "onRequest"):
            routes.append({"method": "ANY" if on == "onRequest" else "CALL", "path": "/" + name, "var": None, "line": line, "framework": "firebase", "handler": name})
            app = _FB_APP.match(args) if on == "onRequest" else None
            if app:
                mounts.append({"prefix": "/" + name, "var": app.group(1), "line": line})
            continue
        # v1 triggers name the provider in the chain (functions.pubsub.schedule(...).onRun); v2 ones are named for it
        pm = _FB_PROVIDER.search(chain)
        provider = pm.group(1) if pm else None
        if (not provider) if chain else (not _FB_V2.match(on)):
            continue
        # what it runs on: the last string in the chain (after any region), else the first argument
        strings = list(FIRST_STRING.finditer(chain))
        what = strings[-1].group(1) if strings else None
        if not what:
            fs = FIRST_STRING.search(re.match(r"^[^)]*", args).group(0))  # type: ignore[union-attr]
            what = fs.group(1) if fs else None
        row: Obj = {"name": name, "on": f"{provider}.{on}" if provider else on}
        if what:
            row["what"] = what
        row["line"] = line
        triggers.append(row)
    return triggers


# httpsCallable(functions, 'approveItem'), httpsCallable<Req, Res>(getFunctions(app), 'x') and the
# older functions.httpsCallable('x'); the generic arguments may span lines
CALLABLE = re.compile(r"\bhttpsCallable\s*(?:<[^;]{0,300}?>)?\s*\(\s*(?:[^,()'\"`]*(?:\([^()]*\))?\s*,\s*)?([\"'`])([\w-]+)\1", A)
DEFS = re.compile(
    r"(?:async\s+)?function\s+([A-Za-z_$][\w$]*)\s*(?:<[^>]{0,300}>)?\s*\(([^)]{0,1000})\)"
    r"|\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:async\s*)?(?:<[^>]{0,300}>\s*)?\(([^)]{0,1000})\)\s*(?::\s*[^=]{1,300}?)?=>",
    A,
)
# helpers that wrap fetch or httpsCallable: past this many in one file, the rest are left out
MAX_WRAPPERS = 40


def callable_path(name: str) -> str:
    """A callable's name as a path: grouped functions deploy as `group-name`, so 'items-approve' -> /items/approve."""
    return "/" + "/".join(s for s in name.split("-") if s)


def callable_calls(code: str, at: LineAt) -> Obj:
    """Calls to Firebase callable functions, by name, plus helpers that wrap httpsCallable
    (`const call = (name, data) => httpsCallable(functions, name)(data)`) and their same-file uses."""
    calls: list[Obj] = [{"path": callable_path(m.group(2)), "method": "CALL", "line": at(m.start())} for m in CALLABLE.finditer(code)]
    wrappers: list[str] = []
    for m in DEFS.finditer(code):
        name = m.group(1) or m.group(3)
        params = m.group(2) if m.group(2) is not None else m.group(4)
        p0m = re.match(r"[A-Za-z_$][\w$]*", params.strip(), A)
        if not p0m:
            continue
        p0 = re.escape(p0m.group(0))
        body = code[m.end() : m.end() + 400]
        if not re.search(r"\bhttpsCallable\s*(?:<[^;]{0,300}?>)?\s*\(\s*(?:[^,()'\"`]*(?:\([^()]*\))?\s*,\s*)?" + p0 + r"\s*[,)]", body, A):
            continue
        wrappers.append(name)
        calls.extend(calls_via(code, name, at(m.start()), at))
        if len(wrappers) >= MAX_WRAPPERS:
            break
    return {"calls": calls, "wrappers": wrappers}


def calls_via(code: str, name: str, skip_line: int = 0, at: LineAt | None = None) -> list[Obj]:
    """Uses of a callable helper: `callFunction('approveItem', data)` -> CALL /approveItem."""
    at = at or line_index(code)
    out: list[Obj] = []
    rx = re.compile(r"(?<![\w$.])" + re.escape(name) + r"\s*(?:<[^;]{0,300}?>)?\s*\(\s*([\"'`])([\w-]+)\1", A)
    for m in rx.finditer(code):
        line = at(m.start())
        if line != skip_line:
            out.append({"path": callable_path(m.group(2)), "method": "CALL", "line": line})
    return out


def callable_calls_via(src: str, local_name: str) -> list[Obj]:
    """The same, in another file that imports the helper (under its local name there)."""
    return calls_via(strip_c_style(src), local_name)


def wrapper_calls(code: str, at: LineAt) -> list[Obj]:
    """Calls through a helper defined in the same file that adds a prefix and fetches, e.g.
      const call = (path, method = 'GET') => apiClient.request(`/inventory${path}`, { method });
      definitions: () => call('/definitions'),
    becomes GET /inventory/definitions. Only same-file helpers whose first parameter is spliced into a URL
    that an HTTP call fetches."""
    out: list[Obj] = []
    flat: list[str] | None = None  # the file's lines, flattened once for every helper
    found = 0
    for m in DEFS.finditer(code):
        name = m.group(1) or m.group(3)
        raw_params = m.group(2) if m.group(2) is not None else m.group(4)
        params = [p.strip() for p in raw_params.split(",") if p.strip()]
        pnames = [(re.match(r"[A-Za-z_$][\w$]*", p, A) or [None])[0] for p in params]  # type: ignore[list-item]
        if not pnames or not pnames[0] or re.match(r"^(get|post|put|patch|delete|request|fetch)\Z", name, A | re.I):
            continue
        raw_body = code[m.end() : m.end() + 700]
        body = flatten_templates(raw_body)
        if not HTTP_CONTEXT.search(body):
            continue
        tpl = spliced(raw_body, pnames[0])
        if tpl is None:
            continue
        method_idx = next(
            (i for i, p in enumerate(pnames) if i > 0 and p and (re.match(r"^method\Z", p, A | re.I) or re.search(r"method\s*:\s*" + re.escape(p) + r"\b", body, A))),
            -1,
        )
        dm = re.search(r"=\s*[\"'`](\w+)[\"'`]", params[method_idx], A) if method_idx > 0 else None
        mc = METHOD_CALL.search(body)
        def_method = (dm.group(1) if dm else None) or (mc.group(1) if mc else None) or "GET"
        call_re = re.compile(r"\b" + re.escape(name) + r"\s*(?:<[^>]*>)?\(\s*([\"'`])((?:\\.|(?!\1)[^\\\n])*)\1([^\n]*)", A)
        def_line = at(m.start())
        found += 1
        if found > MAX_WRAPPERS:
            break
        if flat is None:
            flat = ["" if len(raw) > 2000 else flatten_templates(raw) for raw in code.split("\n")]
        if name not in code:
            continue
        for i, line in enumerate(flat):
            if i + 1 == def_line or name not in line:
                continue  # the definition itself, or no call on this line
            for c in call_re.finditer(line):
                n = normalize_call_literal(tpl + c.group(2))
                if not n or not n["path"] or n["host"]:
                    continue
                verb = None
                if method_idx > 0:
                    vm = re.search(r"[\"'`](GET|POST|PUT|PATCH|DELETE)[\"'`]", c.group(3), A | re.I)
                    verb = vm.group(1) if vm else None
                out.append({"path": n["path"], "method": (verb or def_method).upper(), "line": i + 1})
    return out


def spliced(raw_body: str, param: str) -> str | None:
    """The literal prefix right before ${param} in the helper's URL template (`${BASE}/prefix${path}` -> "/prefix"), or None."""
    m = re.search("`((?:\\$\\{[^}]*\\})*)([^`$]*)\\$\\{\\s*" + re.escape(param) + "\\s*\\}", raw_body)
    return m.group(2) if m else None


# ---------- Python ----------

_PY_IMPORT = re.compile(r"^[ \t]*import[ \t]+([\w., \t]+)" + EOL, AM)
_PY_FROM = re.compile(r"^[ \t]*from[ \t]+([\w.]*)[ \t]+import\b([ \t]+)", AM)
_PY_DEF = re.compile(r"^(?:async[ \t]+)?def[ \t]+([A-Za-z]\w*)", AM)
_PY_CLASS = re.compile(r"^class[ \t]+([A-Za-z]\w*)", AM)
_PY_ROUTER = re.compile(r"^[ \t]*([A-Za-z_]\w*)\s*=\s*(?:\w+\.)?(Blueprint|APIRouter|Router)\(([^)]{0,2000})\)", AM)
_PY_PREFIX = re.compile(r"(?:url_)?prefix\s*=\s*[\"']([^\"']*)[\"']", A)
_PY_ROUTE = re.compile(r"^[ \t]*@([A-Za-z_]\w*)\.(route|get|post|put|patch|delete|api_route|websocket)\(\s*[rf]?[\"']([^\"']*)[\"']([^\n]*)", AM)
_PY_DECORATOR_SPLIT = re.compile(r"\n\s*(?:@|def |async def )")
_PY_DJANGO = re.compile(r"\b(?:re_)?path\(\s*r?[\"']([^\"']*)[\"']\s*,(?!\s*include\()", A)
_PY_DJANGO_INCLUDE = re.compile(r"\b(?:re_)?path\(\s*r?[\"']([^\"']*)[\"']\s*,\s*include\(\s*\(?\s*[\"']([\w.]+)[\"']", A)
_PY_MOUNT = re.compile(r"\b(register_blueprint|include_router|mount)\(\s*([A-Za-z_][\w.]*)", A)
_PY_ROUTE_LINE = re.compile(r"^[ \t]*@\w+\.(route|get|post|put|patch|delete)\(", A)
_CARET_DOLLAR = re.compile(r"^\^|\$\Z")


def extract_py(src: str) -> Obj:
    code = strip_hash(src)
    at = line_index(code)
    imports: list[Obj] = []
    for m in _PY_IMPORT.finditer(code):
        for part in m.group(1).split(","):
            segs = re.split(r"\s+as\s+", part.strip())
            mod = segs[0]
            alias = segs[1].strip() if len(segs) > 1 else None
            if mod:
                row: Obj = {"spec": mod.strip(), "names": []}
                if alias:
                    row["alias"] = alias
                row["line"] = at(m.start())
                imports.append(row)
    # `from x import (a, b, ...)` may list any number of names over many lines; the ")" is found by reading
    # forward once.
    next_paren = forward_index_of(code, ")")
    from_end = 0
    for h in _PY_FROM.finditer(code):
        if h.start() < from_end:
            continue
        p = h.end()
        close = next_paren(p) if code[p : p + 1] == "(" else -1
        if close >= 0:
            what = code[p : close + 1]
            from_end = close + 1
        elif p < len(code) and code[p] != "\n":
            e = code.find("\n", p)
            what = code[p : len(code) if e < 0 else e]
        elif len(h.group(2)) > 1:
            what = h.group(2)[-1:]  # nothing after `import ` but spaces
        else:
            continue
        names: list[str] = []
        aliases: dict[str, str] = {}
        for part in re.sub(r"[()\\]", " ", what).split(","):
            segs = re.split(r"\s+as\s+", part.strip())
            orig = segs[0]
            alias = segs[1] if len(segs) > 1 else None
            if orig and orig != "*":
                names.append(orig.strip())
                if alias:
                    aliases[alias.strip()] = orig.strip()
        imports.append({"spec": h.group(1), "names": names, "aliases": aliases, "from": True, "line": at(h.start())})

    symbols: list[Obj] = []
    for m in _PY_DEF.finditer(code):
        symbols.append({"name": m.group(1), "kind": "function", "line": at(m.start())})
    for m in _PY_CLASS.finditer(code):
        symbols.append({"name": m.group(1), "kind": "class", "line": at(m.start())})
    symbols.sort(key=lambda s: s["line"])

    routes: list[Obj] = []
    routers: dict[str, str] = {}
    for m in _PY_ROUTER.finditer(code):
        pm = _PY_PREFIX.search(m.group(3))
        routers[m.group(1)] = (pm.group(1) if pm else "") or ""
    for m in _PY_ROUTE.finditer(code):
        methods = [m.group(2).upper()]
        if m.group(2) in ("route", "api_route"):
            # the decorator's arguments may continue over several lines, up to the next decorator or def
            rest = _PY_DECORATOR_SPLIT.split(code[m.end() - len(m.group(4)) : m.end() + 400])[0]
            ms = re.search(r"methods\s*=\s*[\[(]([^\])]*)[\])]", rest, A)
            methods = [x.group(1).upper() for x in re.finditer(r"[\"'](\w+)[\"']", ms.group(1), A)] if ms else ["GET"]
        for method in methods:
            routes.append({"method": method, "path": m.group(3), "var": m.group(1), "line": at(m.start())})
    routes.extend(keyed_route_table(code, at))
    # Django urls.py
    for m in _PY_DJANGO.finditer(code):
        routes.append({"method": "ANY", "path": "/" + _CARET_DOLLAR.sub("", m.group(1)), "var": None, "line": at(m.start()), "framework": "django"})

    mounts: list[Obj] = []
    # path('api/orders/', include('orders.urls')): that module's urls sit under the prefix, and this file uses it
    for m in _PY_DJANGO_INCLUDE.finditer(code):
        imports.append({"spec": m.group(2), "names": [], "line": at(m.start())})
        mounts.append({"spec": m.group(2), "prefix": _CARET_DOLLAR.sub("", m.group(1)), "line": at(m.start())})
    for m in _PY_MOUNT.finditer(code):
        # the call's arguments, up to its own closing bracket: dependencies=[Depends(x)] holds brackets of its own
        depth, j = 1, m.end()
        while j < len(code) and depth and j - m.start() < 2000:
            if code[j] == "(":
                depth += 1
            elif code[j] == ")":
                depth -= 1
            j += 1
        args = code[m.end() : j - 1]
        # FastAPI checks applied to every route of the router where it's included:
        # app.include_router(admin.router, dependencies=[Depends(require_admin)])
        dm = re.search(r"dependencies\s*=\s*\[([\s\S]*?)\]", args, A) if m.group(1) == "include_router" else None
        mw = [d.group(1).split(".")[-1] for d in re.finditer(r"\b(?:Depends|Security)\(\s*([\w.]+)", dm.group(1), A)] if dm else []
        pm = _PY_PREFIX.search(args)
        mount_row: Obj = {"var": m.group(2), "prefix": (pm.group(1) if pm else "") or "", "line": at(m.start())}
        if mw:
            mount_row["mw"] = mw
        mounts.append(mount_row)

    calls, hosts = extract_calls(code, _PY_ROUTE_LINE)
    return {"imports": imports, "symbols": symbols, "routes": routes, "mounts": mounts, "calls": calls, "hosts": hosts, "routers": routers}


# ---------- Go ----------

_GO_IMPORT = re.compile(r"^import\s+(?:[\w.]+\s+)?\"([^\"]+)\"", AM)
_GO_BLOCK = re.compile(r"^import\s*\(", AM)
_GO_BLOCK_ITEM = re.compile(r"(?:(?<![\w.])[\w.]+\s+)?\"([^\"]+)\"", A)
_GO_FUNC = re.compile(r"^func\s+(?:\([^)\n]{0,300}\)\s*)?([A-Z]\w*)", AM)
_GO_TYPE = re.compile(r"^type\s+([A-Z]\w*)\s+(struct|interface)?", AM)
_GO_ROUTE = re.compile(r"\.(HandleFunc|Handle|GET|POST|PUT|PATCH|DELETE|Get|Post|Put|Patch|Delete)\(\s*\"(/[^\"]*)\"", A)
_GO_SKIP = re.compile(r"\.(HandleFunc|Handle|GET|POST)\(", A)


def extract_go(src: str) -> Obj:
    code = strip_c_style(src)
    at = line_index(code)
    imports: list[Obj] = []
    for m in _GO_IMPORT.finditer(code):
        imports.append({"spec": m.group(1), "names": [], "line": at(m.start())})
    # import ( ... ) blocks of any length, each ")" found by reading forward once
    next_paren = forward_index_of(code, ")")
    block_end = 0
    for block in _GO_BLOCK.finditer(code):
        if block.start() < block_end:
            continue
        close = next_paren(block.end())
        if close < 0:
            break
        block_end = close + 1
        for m in _GO_BLOCK_ITEM.finditer(code[block.end() : close]):
            imports.append({"spec": m.group(1), "names": [], "line": at(block.start())})
    symbols: list[Obj] = []
    for m in _GO_FUNC.finditer(code):
        symbols.append({"name": m.group(1), "kind": "function", "line": at(m.start())})
    for m in _GO_TYPE.finditer(code):
        symbols.append({"name": m.group(1), "kind": m.group(2) or "type", "line": at(m.start())})
    routes: list[Obj] = []
    for m in _GO_ROUTE.finditer(code):
        method = "ANY" if re.match(r"^handle", m.group(1), re.I) else m.group(1).upper()
        p = re.sub(r"^(GET|POST|PUT|PATCH|DELETE)\s+", "", m.group(2), count=1)
        routes.append({"method": method, "path": p, "var": None, "line": at(m.start())})
    calls, hosts = extract_calls(code, _GO_SKIP)
    return {"imports": imports, "symbols": symbols, "routes": routes, "mounts": [], "calls": calls, "hosts": hosts}


# ---------- Rust ----------


def extract_rust(src: str) -> Obj:
    code = strip_c_style(src)
    at = line_index(code)
    imports: list[Obj] = []
    for m in re.finditer(r"^[ \t]*(?:pub(?:\([^)\n]{0,60}\))?\s+)?mod\s+(\w+)\s*;", code, AM):
        imports.append({"spec": m.group(1), "kind": "mod", "names": [], "line": at(m.start())})
    for m in re.finditer(r"^[ \t]*(?:pub(?:\([^)\n]{0,60}\))?\s+)?use\s+([\w:]+)", code, AM):
        imports.append({"spec": m.group(1), "kind": "use", "names": [], "line": at(m.start())})
    symbols: list[Obj] = []
    for m in re.finditer(r"^[ \t]*pub\s+(?:async\s+)?(fn|struct|enum|trait|type|const|static)\s+(\w+)", code, AM):
        symbols.append({"name": m.group(2), "kind": "function" if m.group(1) == "fn" else m.group(1), "line": at(m.start())})
    routes: list[Obj] = []
    for m in re.finditer(r"#\[(get|post|put|patch|delete)\(\s*\"([^\"]+)\"", code, A):
        routes.append({"method": m.group(1).upper(), "path": m.group(2), "var": None, "line": at(m.start())})
    for m in re.finditer(r"\.route\(\s*\"([^\"]+)\"\s*,\s*(get|post|put|patch|delete)", code, A):
        routes.append({"method": m.group(2).upper(), "path": m.group(1), "var": None, "line": at(m.start())})
    calls, hosts = extract_calls(code)
    return {"imports": imports, "symbols": symbols, "routes": routes, "mounts": [], "calls": calls, "hosts": hosts}


# ---------- JVM ----------

_JVM_CLASS_PREFIX = re.compile(
    r"@RequestMapping\(\s*(?:value\s*=\s*|path\s*=\s*)?\"([^\"]*)\"[^)]{0,500}\)\s*(?:@\w+(?:\([^)]{0,500}\))?\s*){0,20}(?:public\s+)?class", A
)


def extract_jvm(src: str) -> Obj:
    code = strip_c_style(src)
    at = line_index(code)
    pm = re.search(r"^[ \t]*package\s+([\w.]+)", code, AM)
    pkg = pm.group(1) if pm else None
    imports: list[Obj] = [{"spec": m.group(1), "names": [], "line": at(m.start())} for m in re.finditer(r"^[ \t]*import\s+(?:static\s+)?([\w.*]+)", code, AM)]
    symbols: list[Obj] = []
    for m in re.finditer(r"^[ \t]*(?:public\s+|internal\s+)?(?:abstract\s+|final\s+|data\s+|sealed\s+|open\s+)*(class|interface|enum|record|object)\s+(\w+)", code, AM):
        symbols.append({"name": m.group(2), "kind": m.group(1), "line": at(m.start())})
    routes: list[Obj] = []
    cp = _JVM_CLASS_PREFIX.search(code)
    class_prefix = cp.group(1) if cp else ""
    for m in re.finditer(r"@(Get|Post|Put|Patch|Delete|Request)Mapping\(\s*(?:value\s*=\s*|path\s*=\s*)?\"([^\"]*)\"", code, A):
        if m.group(1) == "Request" and m.group(2) == class_prefix:
            continue
        routes.append({"method": "ANY" if m.group(1) == "Request" else m.group(1).upper(), "path": class_prefix + m.group(2), "var": None, "line": at(m.start())})
    calls, hosts = extract_calls(code, re.compile(r"@\w+Mapping", A))
    return {"imports": imports, "symbols": symbols, "routes": routes, "mounts": [], "calls": calls, "hosts": hosts, "pkg": pkg}


# ---------- small ones ----------


def extract_simple(src: str, lang: str) -> Obj:
    code = strip_hash(src) if lang == "ruby" else strip_c_style(src)
    at = line_index(code)
    imports: list[Obj] = []
    if lang == "ruby":
        for m in re.finditer(r"\brequire_relative\s*\(?\s*[\"']([^\"']+)[\"']", code, A):
            imports.append({"spec": "./" + re.sub(r"^\./", "", m.group(1), count=1), "names": [], "line": at(m.start())})
    if lang in ("c", "cpp", "objc"):
        for m in re.finditer(r"^[ \t]*#\s*(?:include|import)\s+\"([^\"]+)\"", code, AM):
            imports.append({"spec": m.group(1), "names": [], "kind": "include", "line": at(m.start())})
    if lang == "php":
        for m in re.finditer(r"\b(?:require|include)(?:_once)?\s*\(?\s*(?:__DIR__\s*\.\s*)?[\"']([^\"']+)[\"']", code, A):
            imports.append({"spec": "." + m.group(1) if m.group(1).startswith("/") else m.group(1), "names": [], "line": at(m.start())})
    if lang == "css":
        for m in re.finditer(r"@(?:import|use|forward)\s+(?:url\()?[\"']([^\"']+)[\"']", code, A):
            imports.append({"spec": m.group(1) if m.group(1).startswith(".") else "./" + m.group(1), "names": [], "line": at(m.start())})
    symbols: list[Obj] = []
    if lang == "ruby":
        for m in re.finditer(r"^[ \t]*(class|module)\s+([A-Z][\w:]*)", code, AM):
            symbols.append({"name": m.group(2), "kind": m.group(1), "line": at(m.start())})
    if lang == "csharp":
        for m in re.finditer(r"^[ \t]*public\s+(?:static\s+|abstract\s+|sealed\s+|partial\s+)*(class|interface|enum|record|struct)\s+(\w+)", code, AM):
            symbols.append({"name": m.group(2), "kind": m.group(1), "line": at(m.start())})
    if lang in ("ruby", "php", "csharp", "swift", "dart", "kotlin"):
        calls, hosts = extract_calls(code)
    else:
        calls, hosts = [], []
    return {"imports": imports, "symbols": symbols, "routes": [], "mounts": [], "calls": calls, "hosts": hosts}


def extract_by_lang(src: str, lang: str, file_path: str) -> Obj:
    if lang in ("typescript", "javascript", "vue", "svelte", "astro"):
        return extract_js(src, file_path)
    if lang == "python":
        return extract_py(src)
    if lang == "go":
        return extract_go(src)
    if lang == "rust":
        return extract_rust(src)
    if lang in ("java", "kotlin", "scala", "groovy"):
        return extract_jvm(src)
    return extract_simple(src, lang)


def extract(src: str, lang: str, file_path: str) -> Obj:
    r = extract_by_lang(src, lang, file_path)
    add_docs(src, lang, r)
    return r


# ---------- docs: file headers, docstrings, JSDoc, route handlers ----------

HASH_LANGS = {"python", "ruby", "shell", "powershell", "r", "elixir", "perl"}
LICENSE = re.compile(r"copyright|license|spdx|eslint-disable|@ts-nocheck|prettier-ignore|^-\*-|coding[:=]|generated by|do not edit", A | re.I)
_DOC_LEAD = re.compile(r"^\s*(/\*\*?|\*/|\*|///?|#+|\"\"\"|''')\s?", A)
_DOC_TAIL = re.compile(r"(\*/|\"\"\"|''')\s*\Z", A)
_SENTENCE = re.compile("^(" + DOT + "{20,220}?[.!?])(\\s|\\Z)", A)


def clean_doc(text: str | None) -> str | None:
    if not text:
        return None
    lines = []
    for ln in text.split("\n"):
        ln = _DOC_TAIL.sub("", _DOC_LEAD.sub("", ln, count=1), count=1).strip()
        if ln and not re.match(r"^@\w+", ln, A) and not re.match(r"^[-=*_]{3,}\Z", ln):
            lines.append(ln)
    # first paragraph only (the blank lines are already gone, so this is every line left)
    s = re.sub(r"\s+", " ", " ".join(lines)).strip()
    if not s or len(s) < 8 or LICENSE.search(s):
        return None
    sentence = _SENTENCE.match(s)
    if sentence:
        return sentence.group(1)
    if len(s) > 220:
        return re.sub(r"\s+\S*\Z", "", s[:217]) + "…"
    return s


def py_doc_after(lines: list[str], idx: int) -> str | None:
    # idx: 0-based line of the def/class (or -1 for module). Find the end of the signature, then a string literal.
    i = idx
    if idx >= 0:
        while i < len(lines) and i < idx + 20 and not (len(lines[i]) <= 500 and re.search(r":\s*(#" + DOT + r"*)?\Z", lines[i], A)):
            i += 1
        i += 1
    else:
        i = 0
    while i < len(lines) and (not lines[i].strip() or (idx < 0 and re.match(r"^\s*(#|from __future__)", lines[i], A))):
        i += 1
    if i >= len(lines):
        return None
    first = lines[i]
    m = re.match(r"^\s*[rRbBuUfF]?(\"\"\"|''')(" + DOT + r"*)\Z", first, A)
    if not m:
        return hash_header(lines) if idx < 0 else None
    q = m.group(1)
    if q in m.group(2):
        return clean_doc(m.group(2)[: m.group(2).index(q)])
    buf = [m.group(2)]
    for j in range(i + 1, min(len(lines), i + 40)):
        k = lines[j].find(q)
        if k >= 0:
            buf.append(lines[j][:k])
            break
        buf.append(lines[j])
    return clean_doc("\n".join(buf))


def hash_header(lines: list[str]) -> str | None:
    buf: list[str] = []
    for ln in lines:
        if ln.startswith("#!"):
            continue
        if re.match(r"^\s*#", ln):
            buf.append(ln)
            continue
        if not ln.strip() and not buf:
            continue
        break
    return clean_doc("\n".join(buf))


def comment_before(lines: list[str], idx: int) -> str | None:
    # idx: 0-based line of the declaration. Skip decorators/annotations, then read a /** */ block or // run.
    i = idx - 1
    while i >= 0 and re.match(r"^\s*@", lines[i]):
        i -= 1
    if i < 0:
        return None
    # (a doc comment is read back at most 60 lines: walking further for every declaration of a large file
    # would take quadratic time)
    if re.search(r"\*/\s*\Z", lines[i]):
        end = i
        while i >= 0 and i > end - 60 and "/*" not in lines[i]:
            i -= 1
        return clean_doc("\n".join(lines[i : end + 1])) if i >= 0 and "/*" in lines[i] else None
    buf: list[str] = []
    while i >= 0 and len(buf) < 60 and re.match(r"^\s*(//|#(?!!))", lines[i]):
        buf.insert(0, lines[i])
        i -= 1
    return clean_doc("\n".join(buf)) if buf else None


def header_comment(lines: list[str]) -> str | None:
    i = 0
    while i < len(lines) and (not lines[i].strip() or re.match(r"^\s*['\"]use (client|server|strict)['\"];?\s*\Z", lines[i], A) or lines[i].startswith("#!")):
        i += 1
    ln = lines[i] if i < len(lines) else ""
    if re.match(r"^\s*/\*", ln):
        start = i
        while i < len(lines) and "*/" not in lines[i]:
            i += 1
        return clean_doc("\n".join(lines[start : i + 1]))
    buf: list[str] = []
    while i < len(lines) and re.match(r"^\s*//", lines[i]):
        buf.append(lines[i])
        i += 1
    return clean_doc("\n".join(buf))


def add_docs(src: str, lang: str, r: Obj) -> None:
    lines = src.split("\n")
    r["doc"] = py_doc_after(lines, -1) if lang == "python" else hash_header(lines) if lang in HASH_LANGS else header_comment(lines)
    for s in r.get("symbols") or []:
        d = py_doc_after(lines, s["line"] - 1) if lang == "python" else comment_before(lines, s["line"] - 1)
        if d:
            s["doc"] = d
    # A route's handler is the first declaration after it (decorator-style frameworks).
    # (a Firebase function's export isn't the handler of the Express routes above it)
    fb_names = {rt.get("handler") for rt in r.get("routes") or [] if rt.get("framework") == "firebase"}
    syms = sorted((s for s in r.get("symbols") or [] if s["name"] not in fb_names), key=lambda s: s["line"])
    for rt in r.get("routes") or []:
        fw = rt.get("framework")
        if fw == "next":
            rt["handler"] = rt["method"]
            continue
        if fw == "table":
            d = next((s.get("doc") for s in r.get("symbols") or [] if s["name"] == rt.get("handler")), None)
            if d:
                rt["doc"] = d
            continue
        if fw == "firebase":
            d = next((s.get("doc") for s in r.get("symbols") or [] if s["name"] == rt.get("handler")), None) or comment_before(lines, rt["line"] - 1)
            if d:
                rt["doc"] = d
            continue
        h = next((s for s in syms if s["line"] >= rt["line"] and s["line"] - rt["line"] <= 12), None)
        if h:
            rt["handler"] = h["name"]
            if h.get("doc"):
                rt["doc"] = h["doc"]
        elif lang == "python":
            m = next((k for k, ln in enumerate(lines[rt["line"] : rt["line"] + 12]) if re.match(r"^\s*(async\s+)?def\s+\w+", ln, A)), -1)
            if m >= 0:
                rt["handler"] = re.search(r"def\s+(\w+)", lines[rt["line"] + m], A).group(1)  # type: ignore[union-attr]
                d = py_doc_after(lines, rt["line"] + m)
                if d:
                    rt["doc"] = d
