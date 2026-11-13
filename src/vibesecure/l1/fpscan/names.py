"""Fallback human-readable names for files and routes, used until real ones are written.

Ported to Python from floorplan (https://github.com/haydenschmitty/floorplan), scripts/lib/names.mjs:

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

import posixpath
import re
from typing import Any

_ACRONYMS = re.compile(
    r"\b(api|ui|ux|id|ids|sku|skus|csv|url|urls|http|db|sql|bc|mcp|pos|gcs|s3|aws|gcp|jwt|pdf|ai|llm|cli|css|html|json|xml|oauth|sso|cdn|dns|ip|io|qa|ci|cd|crud|rpc|grpc|sdk|ttl|uuid|mtg)\b",
    re.A,
)
_GENERIC = re.compile(
    r"^(index|page|layout|route|routes|__init__|__main__|main|mod|lib|app|server|loading|error|not-found|template|default|handler|handlers|views?|urls|models?|schemas?|types?|constants?|utils?|helpers?|config|settings)\Z",
    re.I,
)
_ROLES = {"page": "page", "layout": "layout", "route": "route handler", "__init__": "package", "index": "", "loading": "loading state", "error": "error state"}
_HTTP_METHODS = re.compile(r"^(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS|ANY)\Z")
_VERBS = {"GET": "Get", "POST": "Create", "PUT": "Replace", "PATCH": "Update", "DELETE": "Delete"}


def humanize(id_: Any) -> str:
    raw = str(id_)
    s = re.sub(r"\.[a-z0-9]+\Z", "", raw, flags=re.I)
    s = re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", s)
    s = re.sub(r"([A-Z]+)([A-Z][a-z])", r"\1 \2", s)
    s = re.sub(r"[_\-.\s]+", " ", s).strip().lower()
    s = _ACRONYMS.sub(lambda m: m.group(0).upper(), s)
    return s[0].upper() + s[1:] if s else raw


def _clean_seg(seg: str) -> str:
    seg = re.sub(r"^\((.*)\)\Z", r"\1", seg)
    return re.sub(r"^\[\.{0,3}(.*)\]\Z", r"\1 detail", seg)


def fallback_file_name(p: str) -> str:
    base = posixpath.basename(p)
    stem = re.sub(r"\.[^.]+\Z", "", re.sub(r"\.(test|spec)(?=\.)", "", base, count=1))
    is_test = bool(re.search(r"\.(test|spec)\.[a-z]+\Z", base, re.I) or re.match(r"^test_", base) or re.search(r"_test\.(py|go)\Z", base))
    core = re.sub(r"_test\Z", "", re.sub(r"^test_", "", stem))
    if _GENERIC.match(core):
        # JavaScript's path.dirname gives "." for a bare file name, Python's gives ""
        dirs = [_clean_seg(d) for d in (posixpath.dirname(p) or ".").split("/") if d and not re.match(r"^(src|app|lib|pkg|internal)\Z", d)]
        parent = dirs[-1] if dirs else ""
        role = _ROLES.get(core.lower())
        if parent:
            tail = f" {role}" if role else ("" if role == "" else f" {humanize(core).lower()}")
            name = f"{humanize(parent)}{tail}"
        else:
            name = humanize(core)
    else:
        name = humanize(core)
    return f"{name} tests" if is_test else name


def fallback_route_name(r: dict[str, Any]) -> str:
    handler = r.get("handler")
    if handler and not _HTTP_METHODS.match(handler):
        return humanize(handler)
    segs = [s for s in r["path"].split("/") if s and not re.search(r"[<{:\[*]", s)]
    verb = _VERBS.get(r["method"], r["method"])
    return f"{verb} {humanize(' '.join(segs[-2:]) or 'root').lower()}"


def route_key(r: dict[str, Any]) -> str:
    return f"{r['method']} {r['path']}"
