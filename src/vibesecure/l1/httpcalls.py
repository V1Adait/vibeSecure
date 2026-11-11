"""HTTP calls in the code, and which route each one reaches.

This is what links a browser app to its server (or one service to another) when no import connects
them: `fetch("/api/orders")` in one file, `@app.get("/api/orders")` in another.

Ported to Python from floorplan (https://github.com/haydenschmitty/floorplan), scripts/lib/extract.mjs
(the call literals) and scripts/lib/routes.mjs (segments, scoring and matching):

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

Deliberately approximate, as in the original: text and patterns, good enough to draw the map. An
edge from it is a hint for a reader, never evidence for a finding.
"""

import re
from collections import Counter
from dataclasses import dataclass

HTTP_CONTEXT = re.compile(
    r"\b(fetch|axios|ky|got|request|requests|httpx|aiohttp|session|client|http|https|api|Api|API|endpoint|Endpoint|url|Url|URL|BASE|base)\b"
    r"|\.(get|post|put|patch|delete|head)\s*(<[^>]*>)?\s*\("
    r"|(?<![.\w$])(get|post|put|patch|delete)\s*\(\s*[rf]?[\"'`]/"
)
NAV_CONTEXT = re.compile(r"\b(router\.(push|replace|prefetch)|navigate|redirect|href|revalidatePath|pathname|Link|to=|location\.)\b|window\.location")
STR_LITERAL = re.compile(r"([\"'`])((?:\\.|(?!\1)[^\\\n])*)\1")
IGNORED_HOST = re.compile(r"^(localhost|127\.0\.0\.1|0\.0\.0\.0)(:\d+)?$|\.(test|example|invalid|local|localhost|internal)(:\d+)?$|(^|\.)example\.(com|org|net)$")
FILE_EXT_TAIL = re.compile(r"\.(png|jpe?g|gif|svg|ico|webp|css|js|mjs|ts|tsx|json|html?|txt|md|pdf|csv|xml|woff2?|ttf|map)$", re.I)
METHOD_CALL = re.compile(r"(?:\.|(?<![\w$])(?=(?:get|post|put|patch|delete)\s*\(\s*[rf]?[\"'`]/))(get|post|put|patch|delete)\s*(?:<[^>]*>)?\s*\(", re.I)
METHOD_OPT = re.compile(r"method\s*[:=]\s*[\"'`](\w+)", re.I)
# A route registration or a mount prefix is not a request.
SERVER_LINE = re.compile(
    r"\b\w+\.(use|route)\(\s*[\"'`]/|\b(?:app|server|fastify|hono|routes?|router|[a-z]+Router)\.(?:get|post|put|patch|delete|all|options|head)\(\s*[\"'`]/"
    r"|\bprefix\s*[:=]\s*[\"'`]/|^\s*@"
)
_LEAD_INTERP = re.compile(r"^(?:\$\{[^}]*\}|\{[^}]*\})+")
_TAIL_INTERP = re.compile(r"([A-Za-z0-9_\-])(?:\$\{[^}]*\}|\{[^}]*\})+$")
_PATH_OK = re.compile(r"^/[\w\-.~%/*${}:@<>\[\]]*$")
_ANY_INTERP = re.compile(r"\$\{[^}]*\}|\{[^}]*\}")
_PARAM_SEGMENT = re.compile(r"^(<[^>]*>|\{[^}]*\}|:\w+|\[\.{0,3}[^\]]*\]|\*{1,2}|\$\{[^}]*\})$")
MAX_LINE = 500


@dataclass(frozen=True)
class HttpCall:
    path: str
    method: str  # "" when the call site does not show one
    line: int


@dataclass(frozen=True)
class RouteRef:
    file: str
    method: str  # "ANY" matches every method
    path: str
    line: int


@dataclass(frozen=True)
class CallMatch:
    source: str  # the calling file
    target: str  # the file that serves the route
    method: str
    path: str  # the route's path
    call: str  # the path as the call wrote it
    line: int
    route_line: int


def normalise_call_literal(raw: str) -> tuple[str | None, str | None] | None:
    """(host, path) of a string that reads like a request address, or None."""
    s = raw.strip()
    host: str | None = None
    absolute = re.match(r"^https?://([^/${}\s]+)(.*)$", s, re.I)
    if absolute:
        host, s = absolute.group(1).lower(), absolute.group(2) or "/"
    s = _LEAD_INTERP.sub("", s)  # leading interpolations: ${API_BASE}/x, {BASE_URL}/x
    if not s.startswith("/"):
        return None
    s = re.split(r"[?#]", s)[0]
    s = _TAIL_INTERP.sub(r"\1", s)  # a query string interpolated onto the last segment: `/items${qs}`
    if not _PATH_OK.match(s) or FILE_EXT_TAIL.search(s):
        return None
    if not re.search(r"[a-zA-Z]{2,}", _ANY_INTERP.sub("", s)):
        return (host, None) if host else None
    return host, s


def flatten_templates(line: str) -> str:
    """Collapse every ${...} inside a template literal to ${x}, counting braces, so a nested template reads as one
    literal instead of breaking at the inner backtick."""
    out: list[str] = []
    in_template = False
    i = 0
    while i < len(line):
        c = line[i]
        if c == "\\":
            out.append(line[i : i + 2])
            i += 2
            continue
        if c == "`":
            in_template = not in_template
        elif in_template and c == "$" and line[i + 1 : i + 2] == "{":
            depth, j = 1, i + 2
            while j < len(line) and depth:
                depth += (line[j] == "{") - (line[j] == "}")
                j += 1
            out.append("${x}")
            i = j
            continue
        out.append(c)
        i += 1
    return "".join(out)


def extract_calls(text: str) -> tuple[list[HttpCall], list[tuple[str, int]]]:
    """(calls to a path on this app's own servers, (outside host, line) for calls to a full address)."""
    calls: list[HttpCall] = []
    hosts: list[tuple[str, int]] = []
    for number, raw in enumerate(text.split("\n"), 1):
        if len(raw) > MAX_LINE:
            continue
        line = flatten_templates(raw)
        if NAV_CONTEXT.search(line) or SERVER_LINE.search(line) or not HTTP_CONTEXT.search(line):
            continue
        found = METHOD_CALL.search(line) or METHOD_OPT.search(line)
        method = found.group(1).upper() if found else ""
        for literal in STR_LITERAL.finditer(line):
            n = normalise_call_literal(literal.group(2))
            if n is None:
                continue
            host, path = n
            if host and not IGNORED_HOST.search(host) and "{" not in host:
                hosts.append((host, number))
            if path and not host:
                calls.append(HttpCall(path, method, number))
    return calls, hosts


def route_segments(path: str) -> list[str]:
    return ["*" if _PARAM_SEGMENT.match(s) or _ANY_INTERP.search(s) else s for s in path.split("/") if s]


def _score(call: list[str], route: list[str]) -> tuple[float, str, bool] | None:
    """(score, the part of the route the call did not spell out, thin evidence) or None when they cannot match."""
    n = min(len(call), len(route))
    if n == 0:
        return None
    literal = wild = loose = 0
    for i in range(1, n + 1):
        a, b = call[-i], route[-i]
        if a == b and a != "*":
            literal += 1
        elif b == "*":
            wild += 1  # a route parameter matches anything
        elif a == "*":
            loose += 1  # an interpolation against a fixed route segment: possible, less likely
        else:
            return None
    wild += loose
    extra = max(len(call), len(route)) - n
    if literal == 0:
        return None
    weak = (literal == 1 and wild == 0 and extra > 2) or (literal == 1 and wild > 0 and extra > 0)
    prefix = "/".join(route[: len(route) - n]) if len(route) > len(call) else ""
    return literal * 3 + wild - loose * 0.8 - extra * 0.5 + (1 if extra == 0 else 0) - (100 if weak else 0), prefix, weak


def _folder(path: str) -> str:
    return path.rsplit("/", 1)[0] if "/" in path else ""


def match_calls(calls: dict[str, list[HttpCall]], routes: list[RouteRef]) -> list[CallMatch]:
    """Match each file's calls to the routes. Ties are broken by the caller's learned base prefix: if a client's
    unambiguous calls all land under /api/store, its ambiguous `/orders` means /api/store/orders."""
    prepared = [(r, route_segments(r.path)) for r in routes]
    pending: list[tuple[str, HttpCall, list[tuple[RouteRef, str, bool]]]] = []
    learned: dict[str, Counter[str]] = {}
    for file in sorted(calls):
        for call in calls[file]:
            segments = route_segments(call.path)
            best = float("-inf")
            hits: list[tuple[RouteRef, str, bool]] = []
            for route, route_segs in prepared:
                if route.file == file or (call.method and route.method != "ANY" and route.method != call.method):
                    continue
                scored = _score(segments, route_segs)
                if scored is None:
                    continue
                if scored[0] > best:
                    best, hits = scored[0], [(route, scored[1], scored[2])]
                elif scored[0] == best:
                    hits.append((route, scored[1], scored[2]))
            if not hits:
                continue
            pending.append((file, call, hits))
            if not hits[0][2] and len({h[0].file for h in hits}) == 1:
                for key in (file, _folder(file)):
                    learned.setdefault(key, Counter())[hits[0][1]] += 1

    def top(key: str) -> str | None:
        seen = learned.get(key)
        return seen.most_common(1)[0][0] if seen else None

    out: dict[tuple[str, str, str, str], CallMatch] = {}
    for file, call, hits in pending:
        keep = hits
        own = top(file)
        preferred = own if own is not None else top(_folder(file))
        if hits[0][2]:  # a weak match needs the caller's own track record, not a neighbour's
            keep = [h for h in hits if h[1] == own] if own is not None else []
            if not keep:
                continue
        if not call.method and any(h[0].method == "GET" for h in keep) and len({h[0].method for h in keep}) > 1:
            keep = [h for h in keep if h[0].method in ("GET", "ANY")]  # no method at the call site: fetch defaults to GET
        if len({h[0].file for h in keep}) > 1 and preferred is not None:
            keep = [h for h in keep if h[1] == preferred] or keep
        if len({h[0].file for h in keep}) > 3:
            continue
        for route, _, _ in keep:
            out.setdefault((file, route.file, route.method, route.path), CallMatch(file, route.file, route.method, route.path, call.path, call.line, route.line))
    return list(out.values())


__all__ = ["CallMatch", "HttpCall", "RouteRef", "extract_calls", "flatten_templates", "match_calls", "normalise_call_literal", "route_segments"]
