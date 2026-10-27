"""Entry points of TypeScript/JavaScript apps and what runs before them.

Routes registered by a call (`router.post("/login", limiter, handler)`) are found by
endpoints.py. This adds what those calls and the files around them show:

- the handler: the last function argument, now a definition of its own (`router.post /login#2`)
  or a function the argument names
- the middleware before it, the router's own `router.use(...)` calls before the route, and, where
  the router is mounted (`app.use("/api/auth", authRouter)`), the mount prefix and the middleware
  that runs first (in the mount call, or `app.use(...)` earlier in the same file). Each becomes a
  `guarded_by` edge from the handler; whether it checks identity is for the L2 check to decide.
- routes known from file layout, not calls (Next.js `route.ts`, `"use server"` files, pages/api,
  Supabase Edge Functions), from the data files in conventions/, each enabled only when the scan
  finds the framework (decided 2026-10-27).

Middleware in files the app never mounts is not guessed; a route with none is simply unguarded in
the map, which is what the "route reachable without an authentication check" check looks for.
"""

import re
from dataclasses import dataclass, field
from importlib import resources
from pathlib import PurePosixPath
from typing import Any

import yaml
from tree_sitter import Node as TsNode

from vibesecure.l1.classify import ClassifiedPackage
from vibesecure.l1.endpoints import EndpointDef
from vibesecure.l1.gaps import HANDLER_UNRESOLVED, NO_ROUTES, Gap
from vibesecure.l1.inventory import Inventory
from vibesecure.l1.parse import JS_FAMILY
from vibesecure.l1.resolve.callgraph import CodeGraph
from vibesecure.l1.resolve.structure import CallSite
from vibesecure.schema.evidence import Evidence, ResolvedBy, SyntaxSpan
from vibesecure.schema.graph import Edge, EdgeType, Node, NodeType

HTTP_METHODS = ("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS")
MAX_MOUNT_DEPTH = 4


@dataclass
class EntryResult:
    endpoints: list[EndpointDef] = field(default_factory=list)
    guards: list[Edge] = field(default_factory=list)
    nodes: list[Node] = field(default_factory=list)
    gaps: list[Gap] = field(default_factory=list)
    conventions: list[str] = field(default_factory=list)  # the ones enabled for this repo


@dataclass(frozen=True)
class _Fn:
    """A function argument: a repo definition, or something from a package."""

    target: str  # definition id or package node id
    symbol: str  # what the code wrote
    external: bool


def _ev(file: str, line: int, end_line: int, start: int, end: int, method: str) -> Evidence:
    return Evidence(file=file, start_line=line, end_line=max(line, end_line),
                    span=SyntaxSpan(node_type="call", start_byte=start, end_byte=end), extraction_method=method)  # fmt: skip


class _Entries:
    def __init__(self, cg: CodeGraph, package_ids: dict[str, str]) -> None:
        self.cg = cg
        self.js = cg.js_names
        self.package_ids = package_ids
        self.uses: list[CallSite] = [s for s in cg.sites if s.callee_name == "use" and cg.parsed[s.file].language in JS_FAMILY
                                     and s.callee_base is not None and s.callee_base.type == "identifier"]  # fmt: skip

    def node(self, file: str, start: int, end: int) -> TsNode | None:
        pf = self.cg.parsed.get(file)
        if pf is None:
            return None
        n: TsNode | None = pf.root.descendant_for_byte_range(start, end)
        while n is not None and (n.start_byte, n.end_byte) != (start, end) and n.parent is not None:
            n = n.parent
        return n

    def def_at(self, file: str, start: int, end: int) -> str | None:
        fs = self.cg.structures.get(file)
        for d in fs.definitions if fs is not None else ():
            if d.kind == "function" and d.start_byte == start and d.end_byte == end:
                return d.id
        return None

    def function_arg(self, file: str, arg: TsNode) -> _Fn | None:
        """What a function-valued argument is, or None for anything else (a path, an object)."""
        if arg.type in ("arrow_function", "function_expression", "function"):
            did = self.def_at(file, arg.start_byte, arg.end_byte)
            return _Fn(did, "inline function", False) if did else None
        text = self.cg.parsed[file].text(arg)
        if arg.type == "identifier" and self.js is not None:
            ref = self.js.value(file, f"{file}::<module>", text, arg.start_byte)
            if ref is not None and ref.kind == "function":
                return _Fn(ref.target, text, False)
            if ref is not None and ref.kind == "external":
                return _Fn(self.package_ids.get(ref.package, ref.package), ref.symbol, True)
            return None
        if arg.type == "call_expression":  # `requireRole("admin")`, `rateLimit({...})`
            key = (file, arg.end_byte, False)
            targets = self.cg.site_targets.get(key)
            if targets:
                return _Fn(targets[0], text[:80], False)
            ext = next((x for x in self.cg.externals if x.file == file and x.end_byte == arg.end_byte), None)
            if ext is not None:
                return _Fn(self.package_ids.get(ext.package or "", ext.package or ""), ext.symbol, True)
        return None

    def call_functions(self, file: str, call: TsNode, skip_first_string: bool = True) -> list[_Fn]:
        args = call.child_by_field_name("arguments")
        out: list[_Fn] = []
        for i, a in enumerate(c for c in (args.named_children if args is not None else []) if c.type != "comment"):
            if i == 0 and skip_first_string and a.type in ("string", "template_string"):
                continue
            fn = self.function_arg(file, a)
            if fn is not None:
                out.append(fn)
        return out

    def router_of(self, file: str, call: TsNode) -> str | None:
        fn = call.child_by_field_name("function")
        obj = fn.child_by_field_name("object") if fn is not None and fn.type == "member_expression" else None
        return self.cg.parsed[file].text(obj) if obj is not None and obj.type == "identifier" else None

    def before(self, file: str, router: str, at: int) -> list[tuple[_Fn, str]]:
        """Middleware the router's own `router.use(...)` calls add before byte `at`."""
        out: list[tuple[_Fn, str]] = []
        for u in self.uses:
            if u.file == file and u.callee_base is not None and u.callee_base.text == router and u.end_byte <= at:
                call = self.node(u.file, u.start_byte, u.end_byte)
                if call is not None and not self.is_mount(u.file, call):
                    out += [(fn, f"{router}.use") for fn in self.call_functions(u.file, call)]
        return out

    def is_mount(self, file: str, call: TsNode) -> bool:
        args = call.child_by_field_name("arguments")
        return bool(args and args.named_children and args.named_children[0].type in ("string", "template_string"))

    def mounts(self, file: str, router: str, depth: int = 0) -> list[tuple[str, list[tuple[_Fn, str]]]]:
        """(prefix, middleware) for every place `router` from `file` is mounted, outermost first."""
        if self.js is None or depth > MAX_MOUNT_DEPTH:
            return []
        found: list[tuple[str, list[tuple[_Fn, str]]]] = []
        for u in self.uses:
            call = self.node(u.file, u.start_byte, u.end_byte)
            args = call.child_by_field_name("arguments") if call is not None else None
            items = [a for a in args.named_children if a.type != "comment"] if args is not None else []
            routers = [a for a in items if a.type == "identifier" and self.js.variable(u.file, self.cg.parsed[u.file].text(a)) == (file, router)]
            if not routers or call is None:
                continue
            prefix = self.cg.parsed[u.file].text(items[0]).strip("'\"`") if items and items[0].type == "string" else ""
            guards = [(fn, "mounted with") for a in items if a.end_byte <= routers[0].start_byte
                      for fn in ([self.function_arg(u.file, a)] if a.type != "string" else []) if fn is not None]  # fmt: skip
            outer = u.callee_base.text if u.callee_base is not None else ""
            guards = self.before(u.file, outer, u.start_byte) + guards  # `app.use(auth)` earlier in that file
            parents = self.mounts(u.file, outer, depth + 1) if outer and self.js.variable(u.file, outer) else []
            if parents:
                for pprefix, pguards in parents:
                    found.append((pprefix + prefix, pguards + guards))
            else:
                found.append((prefix, guards))
        return found


def _edge(source: str, fn: _Fn, via: str, ep: EndpointDef, order: int) -> Edge:
    return Edge(
        source=source, target=fn.target, type=EdgeType.GUARDED_BY,
        evidence=_ev(ep.file, ep.start_line, ep.end_line, ep.start_byte, ep.end_byte, f"route middleware ({via})"),
        confidence=0.8, resolved_by=ResolvedBy.STATIC,
        attrs={"via": via, "registered_with": fn.symbol, "order": order, "package": fn.external, "route": ep.node_id},
    )  # fmt: skip


def _registered(e: _Entries, ep: EndpointDef, res: EntryResult) -> EndpointDef:
    call = e.node(ep.file, ep.start_byte, ep.end_byte)
    if call is None or call.type != "call_expression":
        return ep
    fns = e.call_functions(ep.file, call)
    handler = next((f for f in reversed(fns) if not f.external), None)
    if handler is None:
        res.gaps.append(Gap(f"{ep.node_id}: handler not resolved", HANDLER_UNRESOLVED, ep.node_id, ep.file, ep.start_line))
        return ep
    chain: list[tuple[_Fn, str]] = []
    router = e.router_of(ep.file, call)
    mounts = e.mounts(ep.file, router) if router else []
    prefix = mounts[0][0] if len(mounts) == 1 else None  # mounted twice: two paths, keep the route's own
    for _, guards in mounts[:1]:
        chain += guards
    if router:
        chain += e.before(ep.file, router, ep.start_byte)
    chain += [(f, "route middleware") for f in fns if f is not handler]
    for order, (fn, via) in enumerate(chain):
        if fn.target and fn.target != handler.target:
            res.guards.append(_edge(handler.target, fn, via, ep, order))
    return ep.model_copy(update={"handler_id": handler.target, "mounted_at": prefix or None})


# --------------------------------------------------------------------------------- conventions


def _load(name: str) -> dict[str, Any]:
    text = resources.files("vibesecure.l1.conventions").joinpath(name).read_text(encoding="utf-8")
    data = yaml.safe_load(text)
    return data if isinstance(data, dict) else {}


def _segment(seg: str) -> str | None:
    if re.fullmatch(r"\(.*\)", seg) or seg.startswith("@"):
        return None  # route groups and parallel slots are not part of the URL
    if m := re.fullmatch(r"\[\[?\.\.\.(.+?)\]?\]", seg):
        return f":{m.group(1)}*"
    if m := re.fullmatch(r"\[(.+)\]", seg):
        return f":{m.group(1)}"
    return seg


def _url(file: str, path_from: str, file_is_segment: bool) -> str:
    parts = list(PurePosixPath(file).parts)
    if path_from not in parts:
        return "/"
    after = parts[parts.index(path_from) + 1 :]
    stem = PurePosixPath(after[-1]).stem if after else ""
    folders = after[:-1] + ([stem] if file_is_segment and stem != "index" else [])
    segs = [s for s in (_segment(p) for p in folders) if s]
    return "/" + "/".join(segs)


def _exports(e: _Entries, file: str) -> dict[str, str]:
    """Exported functions of a file: export name -> definition id ("default" included)."""
    pf = e.cg.parsed[file]
    out: dict[str, str] = {}
    for n in pf.root.named_children:
        if n.type != "export_statement":
            continue
        decl = n.child_by_field_name("declaration")
        is_default = any(c.type == "default" for c in n.children)
        names: list[str] = []
        if decl is not None and (nm := decl.child_by_field_name("name")) is not None:
            names.append(pf.text(nm))
        elif decl is not None and decl.type == "lexical_declaration":
            names += [pf.text(v.child_by_field_name("name")) for v in decl.named_children  # type: ignore[arg-type]
                      if v.type == "variable_declarator" and v.child_by_field_name("name") is not None]  # fmt: skip
        elif (value := n.child_by_field_name("value")) is not None and value.type == "identifier":
            names.append(pf.text(value))
        for name in names:
            did = f"{file}::{name}"
            if did in e.cg.definitions:
                out["default" if is_default else name] = did
    return out


def _directive(e: _Entries, file: str, text: str) -> bool:
    first = next((c for c in e.cg.parsed[file].root.named_children if c.type != "comment"), None)
    return first is not None and first.type == "expression_statement" and e.cg.parsed[file].text(first).strip(" ;'\"`") == text


def _conventions(e: _Entries, inventory: Inventory, res: EntryResult) -> None:
    files = sorted(f for f in e.cg.structures if e.cg.parsed[f].language in JS_FAMILY)
    present = {p.key for p in inventory.packages}
    middleware_ids: list[tuple[str, str, str]] = []  # (node id, convention, matcher text)
    for spec_file in ("nextjs.yaml", "supabase.yaml"):
        conv = _load(spec_file)
        enabled = conv.get("enabled_by", {})
        if not (set(enabled.get("packages", [])) & present or any(f.startswith(folder + "/") for folder in enabled.get("folders", []) for f in e.cg.structures)):
            continue
        name = str(conv.get("name"))
        res.conventions.append(name)
        for spec in conv.get("endpoints", []):
            for file in files:
                if "files" in spec and not any(PurePosixPath(file).full_match(p) for p in spec["files"]):
                    continue
                if "directive" in spec and not _directive(e, file, spec["directive"]):
                    continue
                exports = _exports(e, file)
                wanted = spec.get("exports", [])
                if wanted == ["module"]:
                    chosen = {"module": f"{file}::<module>"}
                elif wanted == ["*"]:
                    chosen = exports
                else:
                    chosen = {k: v for k, v in exports.items() if k in wanted}
                for export, did in sorted(chosen.items()):
                    method = export if export in HTTP_METHODS else str(spec.get("method", "ANY"))
                    folder = PurePosixPath(file).parent.name
                    path = str(spec["path"]).format(export=export, folder=folder) if "path" in spec else _url(file, str(spec.get("path_from")), bool(spec.get("file_name_is_segment")))
                    d = e.cg.definitions.get(did)
                    start, end = (d.start_byte, d.end_byte) if d else (0, 0)
                    line, end_line = (d.start_line, d.end_line) if d else (1, 1)
                    res.endpoints.append(EndpointDef(
                        file=file, method=method, path=path, handler=d.qualname if d else "<module>", package=f"convention:{name}",
                        start_line=line, end_line=end_line, start_byte=start, end_byte=end, handler_id=did,
                        convention=str(spec.get("kind")),
                    ))  # fmt: skip
        mw = conv.get("middleware")
        if isinstance(mw, dict):
            for file in files:
                if any(PurePosixPath(file).full_match(p) for p in mw.get("files", [])):
                    mw_id = _exports(e, file).get(str(mw.get("export")))
                    if mw_id is not None:
                        config = e.js.module_store(file, "config") if e.js is not None else None
                        matcher = config.value.text if config is not None else ""
                        middleware_ids.append((mw_id, name, matcher))
    # Middleware a convention runs before its routes (Next.js middleware.ts): one node, guarding all.
    for did, name, matcher in middleware_ids:
        d = e.cg.definitions[did]
        mid = f"{d.file}::<middleware>"
        res.nodes.append(Node(id=mid, type=NodeType.MIDDLEWARE, name=d.qualname,
                              evidence=_ev(d.file, d.start_line, d.end_line, d.start_byte, d.end_byte, "convention middleware"),
                              confidence=0.9, resolved_by=ResolvedBy.STATIC,
                              attrs={"function": did, "convention": name, "matcher": matcher[:300]}))  # fmt: skip
        res.guards.append(Edge(source=mid, target=did, type=EdgeType.INVOKES,
                               evidence=_ev(d.file, d.start_line, d.end_line, d.start_byte, d.end_byte, "convention middleware"),
                               confidence=0.9, resolved_by=ResolvedBy.STATIC))  # fmt: skip
        for ep in res.endpoints:
            if ep.package == f"convention:{name}" and ep.handler_id:
                res.guards.append(Edge(
                    source=ep.handler_id, target=mid, type=EdgeType.GUARDED_BY,
                    evidence=_ev(d.file, d.start_line, d.end_line, d.start_byte, d.end_byte, "convention middleware"),
                    # a matcher can exclude routes; without reading it as code we cannot say which
                    confidence=0.6 if matcher else 0.8, resolved_by=ResolvedBy.STATIC,
                    attrs={"via": f"{name} middleware", "matcher": matcher[:300], "route": ep.node_id},
                ))  # fmt: skip


def build_entrypoints(
    cg: CodeGraph | None,
    endpoints: list[EndpointDef],
    inventory: Inventory,
    classified: list[ClassifiedPackage],
    package_ids: dict[str, str],
) -> EntryResult:
    res = EntryResult()
    if cg is None:
        res.endpoints = list(endpoints)
        return res
    e = _Entries(cg, package_ids)
    for ep in endpoints:
        if ep.file in cg.parsed and cg.parsed[ep.file].language in JS_FAMILY:
            res.endpoints.append(_registered(e, ep, res))
        else:
            res.endpoints.append(ep)
    _conventions(e, inventory, res)
    # An HTTP server in use but no route found at all: the long tail the model looks at (step 4).
    if not res.endpoints:
        servers = sorted(c.key for c in classified if any(x.tag.value == "http_server" for x in c.capabilities)
                         and (pkg := inventory.package(c.key)) is not None and pkg.state.value == "used")  # fmt: skip
        if servers:
            res.gaps.append(Gap(f"no route recognised, though {', '.join(servers[:3])} serve(s) HTTP", NO_ROUTES, ", ".join(servers[:3])))
    return res
