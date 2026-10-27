"""TypeScript/JavaScript call resolution from syntax, imports and instances (the baseline).

The precise path is the TypeScript compiler's language server (decided 2026-10-27); this is what
works without it, and what fills in where it gives no answer. It resolves:

- a function defined in the file, or imported from a repo file (relative paths, tsconfig `paths`
  aliases such as `@/lib/x`, `index` files, default, named and namespace imports)
- `this.method()` inside a class, and `obj.method()` where `obj = new Class()` from the repo
- calls into packages through the file's import bindings, also through an instance:
  `supabase.from("notes").select()` where `supabase = createClient(...)`, even when that
  instance is created in another file and imported
- repo functions handed to a package call (`tool({ execute: async () => ... })`)

Like the Python baseline it never matches a method by name alone.
"""

import json
import posixpath
from collections.abc import Iterable
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import TYPE_CHECKING

from tree_sitter import Node

from vibesecure.l1.inventory import ResolvedImport, _strip_json_comments
from vibesecure.l1.resolve.structure import CallSite, Store

if TYPE_CHECKING:
    from vibesecure.l1.resolve.callgraph import _Resolver

EXTENSIONS = (".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".mts", ".cts")
WRAPPERS = ("await_expression", "parenthesized_expression", "non_null_expression", "as_expression", "satisfies_expression")
CONFIDENCE = 0.7
STDLIB_JS = "stdlib:js"
# The runtime's own global names (ECMAScript, the web platform, browser extensions, Node, Deno), like Python's builtins:
# language facts, not a list of libraries. `fetch`, `eval` and `Function` are among them.
GLOBALS = frozenset("""
Array ArrayBuffer Atomics BigInt Boolean DataView Date Error EvalError Function Intl JSON Map Math
Number Object Promise Proxy RangeError ReferenceError Reflect RegExp Set String Symbol SyntaxError
TypeError URIError WeakMap WeakRef WeakSet decodeURI decodeURIComponent encodeURI encodeURIComponent
eval globalThis isFinite isNaN parseFloat parseInt structuredClone queueMicrotask setTimeout
setInterval clearTimeout clearInterval atob btoa fetch Request Response Headers FormData URL
URLSearchParams Blob File FileReader TextEncoder TextDecoder AbortController WebSocket EventSource
crypto console localStorage sessionStorage document window navigator location history
XMLHttpRequest process Buffer require module exports __dirname __filename Deno Bun browser chrome self importScripts
""".split())


@dataclass(frozen=True)
class Ref:
    """What a name refers to."""

    kind: str  # "function", "class", "module" (an imported repo file) or "external"
    target: str = ""  # definition id or file
    package: str = ""  # for "external": the inventory key
    symbol: str = ""
    derived: bool = False  # an instance made from the import, not the import itself


def read_aliases(root: Path, files: Iterable[str]) -> list[tuple[str, list[str]]]:
    """tsconfig/jsconfig `paths` as (prefix, target prefixes), relative to the repo root."""
    out: list[tuple[str, list[str]]] = []
    for rel in sorted(files):
        name = posixpath.basename(rel).lower()
        if not (name.startswith(("tsconfig", "jsconfig")) and name.endswith(".json")):
            continue
        try:
            data = json.loads(_strip_json_comments((root / rel).read_text(encoding="utf-8", errors="replace")))
        except (OSError, ValueError):
            continue
        options = data.get("compilerOptions", {}) if isinstance(data, dict) else {}
        if not isinstance(options, dict):
            continue
        base = posixpath.normpath(posixpath.join(posixpath.dirname(rel), str(options.get("baseUrl") or ".")))
        paths = options.get("paths") or {}
        for key, targets in paths.items() if isinstance(paths, dict) else ():
            if not isinstance(targets, list):
                continue
            prefix = str(key).rstrip("*")
            cleaned = [posixpath.normpath(posixpath.join(base, str(t).rstrip("*"))).removeprefix("./") for t in targets]
            out.append((prefix, [c if c != "." else "" for c in cleaned]))
    return sorted(out, key=lambda a: -len(a[0]))


@dataclass
class JsNames:
    r: "_Resolver"
    files: set[str]
    aliases: list[tuple[str, list[str]]]
    _default: dict[str, str | None] = field(default_factory=dict)
    _active: set[tuple[str, int]] = field(default_factory=set)

    # ------------------------------------------------------------------ modules

    def target_file(self, from_file: str, spec: str) -> str | None:
        candidates: list[str] = []
        if spec.startswith("."):
            candidates.append(posixpath.normpath(posixpath.join(posixpath.dirname(from_file), spec)))
        else:
            for prefix, targets in self.aliases:
                if spec.startswith(prefix):
                    rest = spec[len(prefix) :]
                    candidates += [posixpath.normpath(posixpath.join(t, rest)) if t else posixpath.normpath(rest) for t in targets]
        for c in candidates:
            stem = c[: -len(posixpath.splitext(c)[1])] if c.endswith((".js", ".mjs", ".cjs")) else c  # `./x.js` written for x.ts
            for option in (c, *(stem + e for e in EXTENSIONS), *(c + "/index" + e for e in EXTENSIONS)):
                if option in self.files and option in self.r.structures:
                    return option
        return None

    def default_name(self, file: str) -> str | None:
        if file in self._default:
            return self._default[file]
        found: str | None = None
        pf = self.r.parsed.get(file)
        for node in pf.root.named_children if pf is not None else ():
            if node.type != "export_statement" or not any(c.type == "default" for c in node.children):
                continue
            decl = node.child_by_field_name("declaration")
            value = node.child_by_field_name("value")
            if decl is not None and (name := decl.child_by_field_name("name")) is not None:
                found = pf.text(name)  # type: ignore[union-attr]
            elif value is not None and value.type == "identifier":
                found = pf.text(value)  # type: ignore[union-attr]
        self._default[file] = found
        return found

    def exported(self, file: str, name: str) -> str | None:
        if name == "default":
            dn = self.default_name(file)
            if dn is None:
                return None
            name = dn
        did = f"{file}::{name}"
        return did if did in self.r.defs else None

    def value(self, file: str, scope: str, name: str, at: int) -> Ref | None:
        """What a name used at byte `at` refers to (for stages built on the call graph)."""
        return self._value(file, scope, name, at, 0)

    def variable(self, file: str, name: str, depth: int = 0) -> tuple[str, str] | None:
        """The module-level variable a name stands for, following imports: (file, name). Identity,
        not value: two routers made by the same call are still two routers."""
        if depth > 6:
            return None
        if self.module_store(file, name) is not None:
            return file, name
        r = self.r._binding(file, name)
        if r is None or r.origin != "in_repo":
            return None
        target = self.target_file(file, r.imp.specifier)
        if target is None or not r.imp.imported_name:
            return None
        real = self.default_name(target) if r.imp.imported_name == "default" else r.imp.imported_name
        return self.variable(target, real, depth + 1) if real else None

    def module_store(self, file: str, name: str) -> Store | None:
        fs = self.r.structures.get(file)
        for s in fs.stores if fs is not None else ():
            if s.scope == f"{file}::<module>" and s.target_kind == "name" and s.target_name == name:
                return s
        return None

    # ------------------------------------------------------------------ resolution

    def resolve(self, site: CallSite) -> None:
        key = site.key
        if key in self.r.targets or key in self.r.external or (site.file, site.end_byte) in self._active:
            return
        self._active.add((site.file, site.end_byte))
        try:
            self._resolve(site)
        finally:
            self._active.discard((site.file, site.end_byte))
        if key not in self.r.targets and key not in self.r.external:
            self.r.reason.setdefault(key, "dynamic")

    def _resolve(self, site: CallSite) -> None:
        pf = self.r.parsed[site.file]
        callee = self._node(site.file, site.callee.start_byte, site.callee.end_byte)
        if callee is None:
            return
        if callee.type == "identifier":
            self._identifier(site, pf.text(callee))
            return
        if callee.type != "member_expression":
            return
        root, chain = _chain(pf, callee)
        if root.type == "this" and len(chain) == 1:
            owner = self._method_class(site.caller)
            m = self.r._lookup_method(owner, chain[0][1:]) if owner else None
            if m is not None:
                self.r.targets[site.key] = [(m, "call", "names", CONFIDENCE)]
            return
        if root.type != "identifier":
            return
        name = pf.text(root)
        ref = self._value(site.file, site.caller, name, site.start_byte, 0)
        if ref is None:
            if name in GLOBALS and not self._bound(site.caller, name):
                self.r.external[site.key] = self.r._external(site, STDLIB_JS, name + "".join(chain), False, "names")
            return
        if ref.kind == "module":  # `ns.fn()` on an imported repo module
            if len(chain) == 1:
                did = self.exported(ref.target, chain[0][1:])
                if did is not None:
                    self.r.targets[site.key] = [(did, self._call_kind(did, site), "names", CONFIDENCE)]
        elif ref.kind == "class" and len(chain) == 1:  # `new Formatter()` then `f.format()`
            m = self.r._lookup_method(ref.target, chain[0][1:])
            if m is not None:
                self.r.targets[site.key] = [(m, "call", "names", CONFIDENCE)]
        elif ref.kind == "external":
            self.r.external[site.key] = self.r._external(site, ref.package or None, ref.symbol + "".join(chain), ref.derived, "names")

    def _identifier(self, site: CallSite, name: str) -> None:
        # nested function in the caller, then the file's own definitions, then imports
        d = self.r.defs.get(site.caller)
        while d is not None:
            nested = f"{d.file}::{d.qualname}.{name}" if d.kind != "module" else f"{d.file}::{name}"
            if nested in self.r.defs and self.r.defs[nested].kind in ("function", "class"):
                self.r.targets[site.key] = [(nested, self._call_kind(nested, site), "names", CONFIDENCE)]
                return
            if d.kind != "module" and (name in self.r.structures[d.file].locals.get(d.id, frozenset()) or any(p.name == name for p in d.params)):
                self.r.reason[site.key] = "variable"
                return
            d = self.r.defs.get(d.parent) if d.parent else None
        ref = self._value(site.file, site.caller, name, site.start_byte, 0)
        if ref is None:
            if name in GLOBALS:
                self.r.external[site.key] = self.r._external(site, STDLIB_JS, ("new " if site.construct else "") + name, False, "names")
            return
        if ref.kind == "function":
            self.r.targets[site.key] = [(ref.target, self._call_kind(ref.target, site), "names", CONFIDENCE)]
        elif ref.kind == "class":
            self.r.targets[site.key] = [(ref.target, "constructor", "names", CONFIDENCE)]
        elif ref.kind == "external":
            self.r.external[site.key] = self.r._external(site, ref.package or None, ref.symbol, ref.derived, "names")

    def _bound(self, scope: str, name: str) -> bool:
        d = self.r.defs.get(scope)
        while d is not None and d.kind != "module":
            if name in self.r.structures[d.file].locals.get(d.id, frozenset()) or any(p.name == name for p in d.params):
                return True
            d = self.r.defs.get(d.parent) if d.parent else None
        return False

    def _call_kind(self, did: str, site: CallSite) -> str:
        return "constructor" if self.r.defs[did].kind == "class" or site.construct else "call"

    def _method_class(self, scope: str) -> str | None:
        d = self.r.defs.get(scope)
        while d is not None and not (d.kind == "function" and d.is_method):
            d = self.r.defs.get(d.parent) if d.parent else None
        parent = self.r.defs.get(d.parent) if d is not None and d.parent else None
        return parent.id if parent is not None and parent.kind == "class" else None

    # ------------------------------------------------------------------ values of names

    def _value(self, file: str, scope: str, name: str, at: int, depth: int) -> Ref | None:
        """What a name refers to: a repo function or class, an imported repo module, or a package
        import (or an instance made from one)."""
        if depth > 6:
            return None
        local = self._local_store(file, scope, name)
        if local is not None:
            return self._from_value(local.file, local.scope, local.value.start_byte, local.value.end_byte, depth + 1)
        if f"{file}::{name}" in self.r.defs:
            did = f"{file}::{name}"
            return Ref("class" if self.r.defs[did].kind == "class" else "function", did)
        store = self.module_store(file, name)
        if store is not None:
            return self._from_value(file, store.scope, store.value.start_byte, store.value.end_byte, depth + 1)
        r = self.r._binding(file, name, at)
        if r is None:
            return None
        return self._from_import(file, r, depth)

    def _from_import(self, file: str, r: ResolvedImport, depth: int) -> Ref | None:
        imp = r.imp
        if r.origin == "in_repo":
            target = self.target_file(file, imp.specifier)
            if target is None:
                return None
            if imp.form in ("namespace", "module"):
                return Ref("module", target)
            name = imp.imported_name or ""
            did = self.exported(target, name)
            if did is not None:
                return Ref("class" if self.r.defs[did].kind == "class" else "function", did)
            real = self.default_name(target) if name == "default" else name
            if real:  # an exported instance: `export const supabase = createClient(...)`
                store = self.module_store(target, real)
                if store is not None:
                    return self._from_value(target, store.scope, store.value.start_byte, store.value.end_byte, depth + 1)
                again = self.r._binding(target, real)  # a re-export
                if again is not None:
                    return self._from_import(target, again, depth + 1)
            return None
        if r.origin in ("third_party", "stdlib"):
            package = f"{r.ecosystem}:{r.package}" if r.origin == "third_party" and r.ecosystem else "stdlib:node"
            if imp.form == "member" and imp.imported_name and imp.imported_name != "default":
                base = f"{imp.specifier}.{imp.imported_name}"
            else:
                base = imp.specifier
            return Ref("external", package=package, symbol=base)
        return None

    def _from_value(self, file: str, scope: str, start: int, end: int, depth: int) -> Ref | None:
        node = self._node(file, start, end)
        while node is not None and node.type in WRAPPERS and node.named_children:
            node = node.named_children[0]
        if node is None:
            return None
        if node.type == "identifier":
            return self._value(file, scope, self.r.parsed[file].text(node), node.start_byte, depth + 1)
        if node.type in ("call_expression", "new_expression"):
            site = self.r.site_at.get((file, node.end_byte, False))
            if site is None:
                return None
            self.resolve(site)
            ext = self.r.external.get(site.key)
            if ext is not None:
                return Ref("external", package=ext.package or "", symbol=ext.symbol + "()", derived=True)
            for did, kind, _, _ in self.r.targets.get(site.key, ()):
                if kind == "constructor":
                    return Ref("class", did)
        return None

    def _local_store(self, file: str, scope: str, name: str) -> Store | None:
        d = self.r.defs.get(scope)
        while d is not None and d.kind != "module":
            if name in self.r.structures[d.file].locals.get(d.id, frozenset()):
                for s in self.r.structures[d.file].stores:
                    if s.scope == d.id and s.target_kind == "name" and s.target_name == name:
                        return s
                return None
            d = self.r.defs.get(d.parent) if d.parent else None
        return None

    # ------------------------------------------------------------------ functions handed to packages

    def handed(self) -> None:
        """Repo functions passed to package calls: an inline function value in the arguments, or
        an object or array of them held by a module constant the argument names."""
        for key, ext in list(self.r.external.items()):
            site = self.r.site_at.get(key)
            if site is None or self.r.parsed[site.file].language == "python" or ext.function_args:
                continue
            found: set[str] = set()
            for a in site.arguments:
                found |= self._defs_in(site.file, site.caller, a.value.start_byte, a.value.end_byte)
                if a.value.type == "identifier":
                    found |= self._defs_of_name(site.file, a.value.text, site.start_byte)
                if a.value.type == "object":  # `streamText({ tools })`: shorthand or `tools: tools`
                    node = self._node(site.file, a.value.start_byte, a.value.end_byte)
                    for p in node.named_children if node is not None else ():
                        value = p if p.type == "shorthand_property_identifier" else p.child_by_field_name("value") if p.type == "pair" else None
                        if value is not None and value.type in ("identifier", "shorthand_property_identifier"):
                            found |= self._defs_of_name(site.file, self.r.parsed[site.file].text(value), site.start_byte)
            if found:
                self.r.external[key] = replace(ext, function_args=tuple(sorted(found)))

    def _defs_in(self, file: str, owner: str, start: int, end: int) -> set[str]:
        return {d.id for d in self.r.structures[file].definitions
                if d.kind == "function" and d.parent == owner and start <= d.start_byte and d.end_byte <= end}  # fmt: skip

    def _defs_of_name(self, file: str, name: str, at: int) -> set[str]:
        if f"{file}::{name}" in self.r.defs and self.r.defs[f"{file}::{name}"].kind == "function":
            return {f"{file}::{name}"}
        store = self.module_store(file, name)
        if store is not None:
            return self._defs_in(file, store.scope, store.value.start_byte, store.value.end_byte)
        r = self.r._binding(file, name, at)
        if r is not None and r.origin == "in_repo" and r.imp.imported_name:
            target = self.target_file(file, r.imp.specifier)
            if target is not None:
                real = self.default_name(target) if r.imp.imported_name == "default" else r.imp.imported_name
                if real:
                    return self._defs_of_name(target, real, 0)
        return set()

    def _node(self, file: str, start: int, end: int) -> Node | None:
        pf = self.r.parsed.get(file)
        if pf is None:
            return None
        node: Node | None = pf.root.descendant_for_byte_range(start, end)
        while node is not None and node.parent is not None and (node.parent.start_byte, node.parent.end_byte) == (start, end) and node.type in ("identifier", "property_identifier"):
            node = node.parent
        return node if node is not None and (node.start_byte, node.end_byte) == (start, end) else None


def _chain(pf: object, node: Node) -> tuple[Node, list[str]]:
    """The root of `a.b().c.d` and its steps after the root: [".b", "()", ".c", ".d"]."""
    parts: list[str] = []
    cur = node
    while True:
        if cur.type == "member_expression":
            prop = cur.child_by_field_name("property")
            parts.append("." + (prop.text.decode("utf-8", "replace") if prop is not None and prop.text is not None else "?"))
            nxt = cur.child_by_field_name("object")
        elif cur.type == "call_expression":
            parts.append("()")
            nxt = cur.child_by_field_name("function")
        elif cur.type == "subscript_expression":
            parts.append("[]")
            nxt = cur.child_by_field_name("object")
        elif cur.type in WRAPPERS and cur.named_children:
            nxt = cur.named_children[0]
        else:
            break
        if nxt is None:
            break
        cur = nxt
    return cur, list(reversed(parts))
