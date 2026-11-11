"""HTTP endpoints, found without a model.

A route is a call on an object made by a package, where the method is named after an HTTP verb and
the first argument is the path: `@router.get("/health")` (FastAPI, Flask style) or
`app.post('/x', handler)` (Express style). The verbs are protocol constants, not a list of
frameworks. The code itself must show registration, not a request: the verb call decorates a
function, or is handed a handler. `client.get("/users")` on an HTTP client does neither.

Routes that exist because of where a file sits (Next.js `app/**/route.ts`, `pages/api/**`) are read
from the path (`file_routes`).
"""

import re

from tree_sitter import Node

from vibesecure.l1.inventory import Inventory
from vibesecure.l1.parse import ParsedFile, ancestors, parse_source
from vibesecure.l1.usage import UseSite, symbol_of
from vibesecure.schema.evidence import Frozen

HTTP_VERBS = frozenset({"get", "post", "put", "patch", "delete", "head", "options", "route", "all"})


class EndpointDef(Frozen):
    file: str
    method: str  # "GET", "POST", ... or "ANY"
    path: str
    handler: str  # qualified symbol of the function that serves it, "<inline>" for an anonymous one
    package: str
    start_line: int
    end_line: int
    start_byte: int
    end_byte: int
    confirmed: bool = True  # the package is classified as an HTTP server (not only shaped like one)
    handler_id: str | None = None  # the serving definition's node id, when it is not `file::handler`
    mounted_at: str | None = None  # prefix the router is mounted at (`app.use("/api/auth", router)`)
    convention: str | None = None  # set for routes known from file layout (Next.js, Supabase), not a call

    @property
    def node_id(self) -> str:
        return f"{self.file}::endpoint:{self.method} {self.path}"


def _string_value(pf: ParsedFile, node: Node) -> str | None:
    if node.type != "string":
        return None
    text = pf.text(node)
    for quote in ('"""', "'''", '"', "'", "`"):
        if text.endswith(quote) and quote in text:
            inner = text[text.index(quote) + len(quote) : -len(quote)]
            return inner
    return None


def _enclosing_call(node: Node) -> Node | None:
    cur: Node | None = node
    while cur is not None:
        if cur.type in ("call", "call_expression"):
            return cur
        cur = cur.parent
    return None


def _flask_methods(pf: ParsedFile, call: Node) -> list[str]:
    arguments = call.child_by_field_name("arguments")
    if arguments is None:
        return []
    for arg in arguments.named_children:
        if arg.type == "keyword_argument":
            name = arg.child_by_field_name("name")
            value = arg.child_by_field_name("value")
            if name is not None and value is not None and pf.text(name) == "methods":
                return [m.upper() for n in value.named_children if (m := _string_value(pf, n))]
    return []


def _handler(pf: ParsedFile, call: Node) -> str:
    # Python: the call sits in a decorator of the function it serves.
    for parent in ancestors(call):
        if parent.type == "decorated_definition":
            definition = parent.child_by_field_name("definition")
            name = definition.child_by_field_name("name") if definition is not None else None
            return symbol_of(pf, name) if name is not None else "<inline>"
    # JavaScript: app.get("/x", handler) names the handler, or passes a function inline.
    arguments = call.child_by_field_name("arguments")
    if arguments is not None:
        for arg in arguments.named_children[1:]:
            if arg.type == "identifier":
                return pf.text(arg)
    return "<inline>"


_FUNCTION_VALUES = ("identifier", "arrow_function", "function_expression", "function", "member_expression")


def _registers(pf: ParsedFile, call: Node) -> bool:
    """The verb call registers a route: in Python it decorates a definition (`client.post("/x",
    payload)` is a request); in JavaScript it is given a handler function after the path."""
    if pf.language == "python":
        return call.parent is not None and call.parent.type == "decorator"
    arguments = call.child_by_field_name("arguments")
    return arguments is not None and any(a.type in _FUNCTION_VALUES for a in arguments.named_children[1:])


def find_endpoints(sources: dict[str, bytes], inventory: Inventory) -> list[EndpointDef]:
    """Routes registered by a call on something a package made. The shape is the evidence (a verb method given a path,
    decorating a function in Python or handed a handler in JavaScript); no list of frameworks decides."""
    index = {(r.imp.file, r.index): f"{r.ecosystem}:{r.package}" for r in inventory.imports if r.package and r.ecosystem}
    parsed: dict[str, ParsedFile | None] = {}
    found: dict[tuple[str, str, str], EndpointDef] = {}
    candidates: list[tuple[UseSite, str]] = []
    for use in inventory.uses:
        key = index.get((use.file, use.binding))
        if key is not None and use.chain and use.kind in ("call", "decorator"):
            if use.chain.rsplit(".", 1)[-1].lower() in HTTP_VERBS:
                candidates.append((use, key))
    for use, key in sorted(candidates, key=lambda c: (c[0].file, c[0].start_byte)):
        if use.file not in parsed:
            data = sources.get(use.file)
            parsed[use.file] = parse_source(use.file, data) if data is not None else None
        pf = parsed[use.file]
        if pf is None:
            continue
        node = pf.root.descendant_for_byte_range(use.start_byte, use.end_byte)
        call = _enclosing_call(node) if node is not None else None
        arguments = call.child_by_field_name("arguments") if call is not None else None
        if call is None or arguments is None or not arguments.named_children:
            continue
        path = _string_value(pf, arguments.named_children[0])
        if path is None or not path.startswith("/") and path != "":
            continue
        verb = (use.chain or "").rsplit(".", 1)[-1].lower()
        if not _registers(pf, call):
            continue  # a request (`client.get("/users")`), even on a package tagged as a server
        methods = [verb.upper()] if verb not in ("route", "all") else (_flask_methods(pf, call) or ["ANY"])
        handler = _handler(pf, call)
        for method in methods:
            endpoint = EndpointDef(
                file=use.file, method=method, path=path, handler=handler, package=key,
                start_line=call.start_point[0] + 1, end_line=call.end_point[0] + 1,
                start_byte=call.start_byte, end_byte=call.end_byte,
            )  # fmt: skip
            found.setdefault((endpoint.file, endpoint.method, endpoint.path), endpoint)
    return sorted(found.values(), key=lambda e: (e.file, e.start_byte))


# Next.js keeps its API routes in files: `app/**/route.ts` exports one function per method, `pages/api/**` one handler.
# (The path rule follows floorplan's scripts/lib/extract.mjs, MIT, Copyright (c) 2026 Hayden Smith; see l1/httpcalls.py.)
_NEXT_APP = re.compile(r"(?:^|/)(?:src/)?app/(.*?)/?route\.(?:t|j)sx?$")
_NEXT_PAGES = re.compile(r"(?:^|/)(?:src/)?pages/(api/.*?)(?:/index)?\.(?:t|j)sx?$")
_NEXT_METHODS = ("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS")


def file_routes(file: str, symbols: dict[str, tuple[int, int, int, int]]) -> list[EndpointDef]:
    """Routes a file serves because of where it sits. `symbols`: the file's top-level functions -> (first line, last
    line, start byte, end byte)."""
    hit = _NEXT_APP.search(file) or _NEXT_PAGES.search(file)
    if hit is None:
        return []
    path = "/" + "/".join(s for s in hit.group(1).split("/") if s and not (s.startswith("(") and s.endswith(")")) and not s.startswith("@"))
    methods = [m for m in _NEXT_METHODS if m in symbols] if "/route." in f"/{file}" else []
    out: list[EndpointDef] = []
    for method in methods or ["ANY"]:
        first, last, start, end = symbols.get(method) or symbols.get("handler") or (1, 1, 0, 0)
        out.append(EndpointDef(file=file, method=method, path=path, handler=method if method in symbols else ("handler" if "handler" in symbols else "<inline>"),
                               package="npm:next", start_line=first, end_line=last, start_byte=start, end_byte=end, convention="next"))  # fmt: skip
    return out

