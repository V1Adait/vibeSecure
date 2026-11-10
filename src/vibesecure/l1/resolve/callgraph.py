"""The repo's call graph: which function calls which, and which calls go into packages.

Python: mypy resolves names, imports, inheritance and types (python.py). flow.py follows functions
passed as arguments, closures returned by functions, and functions kept in fields or containers.
Method calls also reach subclass overrides and Protocol implementations. Where mypy gave nothing
(a file it could not analyse, unreachable code), a baseline resolves by name and import only.
Calls into packages are attributed through the file's own import bindings from the inventory, so
the package key is the one classification uses.

Every edge says what kind of call it is, what resolved it (`types`, `flow` or `names`) and how
sure we are. A method name shared by two classes never produces an edge to both. The one
name-based step, an attribute of an untyped object named like exactly one repo member (FastAPI's
`app.state.intake.process`), is marked `names` with confidence 0.5.
"""

import builtins
import re
from collections import Counter, defaultdict
import posixpath
from collections.abc import Callable
from concurrent.futures import Future, ThreadPoolExecutor
from dataclasses import dataclass, field, replace
from functools import cached_property
from pathlib import Path, PurePosixPath

from vibesecure.l0.binaries import BinaryError
from vibesecure.l0.coverage import classify, package_bin_files
from vibesecure.l1.inventory import MAX_FILE_BYTES, Inventory, ResolvedImport, is_test_path, looks_generated
from vibesecure.l1.parse import JS_FAMILY, ParsedFile, language_for, parse_source
from vibesecure.l1.usage import UseSite
from vibesecure.l1.resolve.flow import FlowIndex, ValueFinder, build_store_index
from vibesecure.l1.resolve.js import JsNames, read_aliases
from vibesecure.l1.resolve.modules import partition, python_modules
from vibesecure.l1.resolve.python import ClassFact, MypyFacts, Origin, Target, run_mypy
from vibesecure.l1.resolve.structure import Argument, CallSite, Definition, Expr, FileStructure, Store, python_structure
from vibesecure.l1.resolve.structure_js import js_structure
from vibesecure.l1.timing import PhaseClock
from vibesecure.l1.resolve.tsserver import MAX_QUERIES, Query, ServerAnswers, ask_definitions, utf16_column

CONFIDENCE: dict[str, float] = {
    "call": 0.95, "constructor": 0.95, "union": 0.9, "decorator": 0.9,  # mypy
    "local": 0.9, "callback": 0.85, "closure": 0.85, "field": 0.8, "container": 0.75, "value": 0.7,  # flow
    "implementation": 0.75, "override": 0.7,  # dynamic dispatch on a resolved method
    "name_call": 0.7, "name_constructor": 0.7, "name_decorator": 0.7,  # baseline
    "handed_to": 0.6,  # a repo function given to a package, which may call it
    "server": 0.9,  # TypeScript language server definition
    "guess": 0.5,  # reached only through an attribute of an untyped object named like one repo member
}  # fmt: skip
STDLIB = "stdlib:python"
_BUILTINS = frozenset(dir(builtins))  # the language's own names, not a list of libraries

SiteKey = tuple[str, int, bool]
Resolved = tuple[str, str, str, float]  # (callee def id, kind, method, confidence)


@dataclass(frozen=True, slots=True)
class CallEdge:
    caller: str
    callee: str
    kind: str  # call, constructor, decorator, local, callback, closure, field, container, override, implementation, handed_to
    method: str  # "types", "flow" or "names"
    confidence: float
    file: str
    start_line: int
    end_line: int
    start_byte: int
    end_byte: int


@dataclass(frozen=True, slots=True)
class ExternalCall:
    caller: str
    file: str
    start_line: int
    end_line: int
    start_byte: int
    end_byte: int
    package: str | None  # inventory key ("pypi:langchain-core"), "stdlib:python", or None if unknown
    symbol: str  # "langchain_core.language_models.BaseChatModel.astream"
    derived: bool  # called on something made from the import (`llm = model.bind_tools(...)`)
    method: str  # "types" or "names"
    via: str  # "call" or "decorator"
    function_args: tuple[str, ...] = ()  # repo functions passed to it: callbacks, tools, route handlers


@dataclass
class ResolveStats:
    python_files: int = 0
    js_files: int = 0  # TypeScript and JavaScript, resolved by syntax and imports
    typed_files: int = 0
    test_files_skipped: int = 0
    excluded: dict[str, str] = field(default_factory=dict)
    call_sites: int = 0
    resolved_repo: int = 0
    resolved_external: int = 0
    unresolved: Counter[str] = field(default_factory=Counter)
    edges_by_kind: Counter[str] = field(default_factory=Counter)
    seconds_types: float = 0.0
    mypy_version: str = ""
    ts_version: str = ""  # the TypeScript language server, when it answered
    timings: dict[str, float] = field(default_factory=dict)  # seconds per step of the build
    ts_queries: int = 0
    ts_resolved: int = 0
    ts_failed: int = 0  # questions the server did not answer
    failures: list[str] = field(default_factory=list)

    def summary(self) -> str:
        total = max(self.call_sites, 1)
        done = self.resolved_repo + self.resolved_external
        return (
            f"{self.python_files} Python files ({self.typed_files} type-analysed), {self.js_files} TypeScript/JavaScript files, "
            f"{self.test_files_skipped} test files left out; "
            f"{self.call_sites} call sites: {self.resolved_repo} to repo code, {self.resolved_external} into packages or the "
            f"standard library, {self.call_sites - done} unresolved ({100 * done / total:.0f}% resolved)"
        )


@dataclass(frozen=True)
class Unresolved:
    """A call the resolver could not place, and why."""

    site: CallSite
    reason: str


@dataclass
class CodeGraph:
    definitions: dict[str, Definition]
    edges: list[CallEdge]
    externals: list[ExternalCall]
    stats: ResolveStats
    # Kept in memory for the stages built on the call graph (harness extraction), never stored.
    structures: dict[str, FileStructure] = field(default_factory=dict)
    parsed: dict[str, ParsedFile] = field(default_factory=dict)
    flow: FlowIndex | None = None
    site_targets: dict[SiteKey, list[str]] = field(default_factory=dict)
    sites: list[CallSite] = field(default_factory=list)
    js_names: "JsNames | None" = None  # TypeScript/JavaScript name resolution, for later stages
    unresolved: list[Unresolved] = field(default_factory=list)
    # (file, local name) -> (the repo file that defines it, its name there), for `from .base import PROMPT`: lets later
    # stages follow a constant, not only a function, across files.
    imported_name: "Callable[[str, str], tuple[str, str] | None] | None" = None

    @cached_property
    def site_index(self) -> dict[tuple[str, int], CallSite]:
        """The call that ends at (file, byte), not counting decorator applications."""
        return {(s.file, s.end_byte): s for s in self.sites if not s.decorator}

    @cached_property
    def handing_calls_by_file(self) -> dict[str, list[ExternalCall]]:
        """Library calls that are handed a repo function (`Depends(get_user)`), by file, in `externals` order."""
        out: dict[str, list[ExternalCall]] = defaultdict(list)
        for x in self.externals:
            if x.function_args:
                out[x.file].append(x)
        return dict(out)

    @cached_property
    def by_file(self) -> dict[str, list[Definition]]:
        out: dict[str, list[Definition]] = defaultdict(list)
        for d in self.definitions.values():
            out[d.file].append(d)
        return dict(out)


_JS_SUFFIXES = (".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs")


class _Resolver:
    def __init__(
        self,
        structures: dict[str, FileStructure],
        parsed: dict[str, ParsedFile],
        modules: dict[str, str],
        facts: MypyFacts | None,
        inventory: Inventory,
        groups: list[list[str]],
        aliases: list[tuple[str, list[str]]] | None = None,
    ) -> None:
        self.structures = structures
        self.parsed = parsed
        self.facts = facts
        self.module_of = modules
        self.file_of = {m: f for f, m in modules.items()}
        # Module names repeat across builds (two apps with an `app` package): a module is looked
        # up in the build of the file that refers to it.
        self.group_of = {f: i for i, g in enumerate(groups) for f in g}
        self.group_file = {(i, modules[f]): f for i, g in enumerate(groups) for f in g}
        self.defs: dict[str, Definition] = {d.id: d for fs in structures.values() for d in fs.definitions}
        self.by_line = {(d.file, d.start_line, d.name): d.id for d in self.defs.values() if d.kind != "module"}
        self.imports: dict[str, list[ResolvedImport]] = defaultdict(list)
        for r in inventory.imports:
            self.imports[r.imp.file].append(r)
        self.methods: dict[str, dict[str, str]] = defaultdict(dict)
        for d in self.defs.values():
            parent = self.defs.get(d.parent) if d.parent else None
            if d.kind == "function" and parent is not None and parent.kind == "class":
                self.methods[parent.id].setdefault(d.name, d.id)
        self.sites = [s for fs in structures.values() for s in fs.calls] + self._decorator_sites()
        self.site_at: dict[SiteKey, CallSite] = {s.key: s for s in self.sites}
        self.targets: dict[SiteKey, list[Resolved]] = {}
        self.external: dict[SiteKey, ExternalCall] = {}
        self.reason: dict[SiteKey, str] = {}
        self._classes()
        self._facts_index()
        self.js = JsNames(self, set(structures), aliases or [])

    # ------------------------------------------------------------------ setup

    def _decorator_sites(self) -> list[CallSite]:
        """`@d` on `f` is the call `d(f)`, made where the definition sits."""
        out: list[CallSite] = []
        for d in self.defs.values():
            if d.parent is None:
                continue
            for e in d.decorator_exprs:
                arg = Argument(None, Expr(d.start_byte, d.end_byte, "definition", d.id))
                name = e.text.rsplit(".", 1)[-1] if e.type in ("identifier", "attribute") else None
                out.append(CallSite(d.file, d.parent, d.start_line, d.start_line, e.start_byte, e.end_byte,
                                    e, name, None, (arg,), decorator=True))  # fmt: skip
        return out

    def _classes(self) -> None:
        self.class_id: dict[str, str] = {}
        self.class_fact: dict[str, ClassFact] = {}
        for c in self.facts.classes if self.facts else ():
            file = c.file or self._file_for(c.module, None)
            if file is None:
                continue
            did = self.by_line.get((file, c.line, c.name))
            if did is None and c.qualname and f"{file}::{c.qualname}" in self.defs:
                did = f"{file}::{c.qualname}"
            if did is not None:
                self.class_id[c.fullname] = did
                self.class_fact[did] = c
        self.supers: dict[str, list[str]] = {}
        self.subs: dict[str, set[str]] = defaultdict(set)
        self.implementers: dict[str, set[str]] = defaultdict(set)
        for did, c in self.class_fact.items():
            self.supers[did] = [self.class_id[b] for b in c.ancestors if b in self.class_id]
            for b in self.supers[did]:
                self.subs[b].add(did)
            for p in c.implements:
                if p in self.class_id:
                    self.implementers[self.class_id[p]].add(did)

    def _facts_index(self) -> None:
        self.refs: dict[tuple[str, int, int], str] = {}
        self.fields: dict[tuple[str, int, int], tuple[str, str]] = {}
        if self.facts is None:
            return
        for file, ff in self.facts.files.items():
            for (a, b), t in ff.refs.items():
                did = self._def_of(t, file)
                if did is not None:
                    self.refs[(file, a, b)] = did
            for (a, b), (cls, attr) in ff.fields.items():
                cid = self.class_id.get(cls)
                if cid is not None:
                    self.fields[(file, a, b)] = (cid, attr)

    def _file_for(self, module: str, near: str | None) -> str | None:
        if near is not None and near in self.group_of:
            found = self.group_file.get((self.group_of[near], module))
            if found is not None:
                return found
        return self.file_of.get(module)

    def _def_of(self, t: Target, near: str) -> str | None:
        file = self._file_for(t.module, near)
        if file is None:
            return None
        did = self.by_line.get((file, t.line, t.name))
        if did is None and t.qualname and f"{file}::{t.qualname}" in self.defs:
            did = f"{file}::{t.qualname}"
        return did

    # ------------------------------------------------------------------ pass 1: types, then names

    def resolve_direct(self) -> None:
        for site in self.sites:
            if self.parsed[site.file].language in JS_FAMILY:
                self.js.resolve(site)
                continue
            if site.decorator:
                self._decorator(site)
                continue
            key = site.key
            ff = self.facts.files.get(site.file) if self.facts else None
            fact = ff.calls.get(site.end_byte) if ff is not None else None
            if fact is not None and fact.start_byte < site.start_byte:
                fact = None  # a call mypy made up (an f-string's `str.format`) that ends at the same byte
            if fact is not None:
                if fact.targets:
                    self._from_targets(site, fact.targets)
                elif fact.origin is not None:
                    self._from_origin(site, fact.origin)
                else:
                    self.reason[key] = "field" if fact.field else "variable" if fact.variable else f"untyped ({fact.why})"
            if key not in self.targets and key not in self.external:
                self._by_names(site)
        self.js.handed()

    def _decorator(self, site: CallSite) -> None:
        e = site.callee
        if e.type == "call":
            # `@router.get("/x")`: the function goes to whatever that call returned.
            inner = self.site_at.get((site.file, e.end_byte, False))
            if inner is not None and inner.key in self.external:
                self.external[site.key] = replace(self.external[inner.key], caller=site.caller, via="decorator")
            else:
                self.reason[site.key] = "decorator factory"  # flow resolves the returned decorator
            return
        ref = self.refs.get((site.file, e.start_byte, e.end_byte))
        if ref is not None:
            self.targets[site.key] = [(ref, "decorator", "types", CONFIDENCE["decorator"])]
            return
        self._by_names(site)

    def _from_targets(self, site: CallSite, targets: tuple[Target, ...]) -> None:
        union = len(targets) > 1
        resolved: list[Resolved] = []
        for t in targets:
            did = self._def_of(t, site.file)
            if did is not None:
                kind = "constructor" if t.ctor else "call"
                resolved.append((did, kind, "types", CONFIDENCE["union" if union else kind]))
            elif self._file_for(t.module, site.file) is None and not resolved:
                self.external[site.key] = self._external(site, STDLIB, f"{t.module}.{t.qualname or t.name}", False, "types")
        if resolved:
            self.targets[site.key] = resolved
            self.external.pop(site.key, None)

    def _from_origin(self, site: CallSite, origin: Origin) -> None:
        module, local = self._split_module(origin.name)
        file = self._file_for(module, site.file)
        package, base = self._binding_path(file, local)
        if package is None and file is not None:
            # An import inside a function is named after where it sits
            # (`Bm25Encoder.SparseTextEmbedding`): the binding is the first part the file imports.
            parts = local.split(".")
            for i in range(1, len(parts)):
                if self._binding(file, parts[i]) is not None:
                    package, base = self._binding_path(file, ".".join(parts[i:]))
                    break
        self.external[site.key] = self._external(site, package, base + "".join(origin.chain), origin.derived, "types")

    def _split_module(self, name: str) -> tuple[str, str]:
        parts = name.split(".")
        for i in range(len(parts) - 1, 0, -1):
            mod = ".".join(parts[:i])
            if mod in self.file_of:
                return mod, ".".join(parts[i:])
        return "", name

    def _binding(self, file: str | None, local: str, at: int | None = None) -> ResolvedImport | None:
        if file is None:
            return None
        best: ResolvedImport | None = None
        for r in self.imports.get(file, ()):
            if r.imp.local_name != local:
                continue
            if at is not None and r.imp.lazy and not self._same_function(file, r.imp.start_byte, at):
                continue
            if best is None or (best.imp.lazy and not r.imp.lazy):
                best = r
        return best

    def _same_function(self, file: str, a: int, b: int) -> bool:
        fs = self.structures.get(file)
        inner = [d for d in fs.definitions if d.kind == "function" and d.start_byte <= a < d.end_byte] if fs else []
        if not inner:
            return False
        fn = min(inner, key=lambda d: d.end_byte - d.start_byte)
        return fn.start_byte <= b < fn.end_byte

    def _binding_path(self, file: str | None, local: str) -> tuple[str | None, str]:
        """(package key, dotted import path) for a dotted name as written in a file."""
        head, _, rest = local.partition(".")
        r = self._binding(file, head)
        if r is None:
            return None, local
        imp = r.imp
        if imp.form == "member" and imp.imported_name:
            base = f"{imp.specifier}.{imp.imported_name}"
        elif imp.local_name != imp.specifier.split(".")[0]:
            base = imp.specifier  # `import a.b as z`
        else:
            base = imp.local_name or imp.specifier  # `import a.b` binds `a`
        if r.origin == "third_party" and r.ecosystem:
            package: str | None = f"{r.ecosystem}:{r.package}"
        else:
            package = STDLIB if r.origin == "stdlib" else None
        return package, base + ("." + rest if rest else "")

    @staticmethod
    def _external(site: CallSite, package: str | None, symbol: str, derived: bool, method: str) -> ExternalCall:
        return ExternalCall(site.caller, site.file, site.start_line, site.end_line, site.start_byte, site.end_byte,
                            package, symbol, derived, method, "decorator" if site.decorator else "call")  # fmt: skip

    # ------------------------------------------------------------------ baseline

    def _by_names(self, site: CallSite) -> None:
        """Name and import resolution only, for files or calls mypy did not cover."""
        key = site.key
        callee, name = site.callee, site.callee_name
        kind = "decorator" if site.decorator else None
        if callee.type == "identifier" and name:
            if self._bound_locally(site.caller, name):
                self.reason.setdefault(key, "variable")
                return
            here = f"{site.file}::{name}"
            if here in self.defs and self.defs[here].kind in ("function", "class"):
                k = kind or ("constructor" if self.defs[here].kind == "class" else "call")
                self.targets[key] = [(here, k, "names", CONFIDENCE["name_" + k])]
                return
            r = self._binding(site.file, name, site.start_byte)
            if r is not None:
                self._from_binding(site, r, [], kind)
                return
            if name in _BUILTINS:  # `@staticmethod`, `len(...)` where mypy gave no answer
                self.external[key] = self._external(site, STDLIB, f"builtins.{name}", False, "names")
                return
            self.reason.setdefault(key, "unknown name")
            return
        if callee.type == "attribute" and name:
            chain = callee.text.split(".")
            if len(chain) == 2 and chain[0].isidentifier():
                owner = self._method_owner(site.caller, chain[0])
                if owner is not None:
                    found = self._lookup_method(owner, name)
                    if found is not None:
                        k = kind or "call"
                        self.targets[key] = [(found, k, "names", CONFIDENCE["name_" + k])]
                    else:
                        self.reason.setdefault(key, "attribute of self")
                    return
            if all(c.isidentifier() for c in chain) and not self._bound_locally(site.caller, chain[0]):
                r = self._binding(site.file, chain[0], site.start_byte)
                if r is not None:
                    self._from_binding(site, r, chain[1:], kind)
                    return
        self.reason.setdefault(key, "dynamic")

    def _from_binding(self, site: CallSite, r: ResolvedImport, rest: list[str], kind: str | None) -> None:
        key = site.key
        if r.origin == "in_repo":
            did = self._in_repo(site.file, r, rest)
            if did is not None:
                k = kind or ("constructor" if self.defs[did].kind == "class" else "call")
                self.targets[key] = [(did, k, "names", CONFIDENCE["name_" + k])]
            else:
                self.reason.setdefault(key, "repo name not found")
            return
        package, base = self._binding_path(site.file, r.imp.local_name or "")
        self.external[key] = self._external(site, package, ".".join([base, *rest]), False, "names")

    def _js_file(self, file: str, specifier: str) -> str | None:
        """The repo file a relative (or `@/`) TypeScript/JavaScript import points at, trying the usual extensions and index files."""
        if specifier.startswith("."):
            bases = [posixpath.normpath(posixpath.join(posixpath.dirname(file), specifier))]
        elif specifier.startswith(("@/", "~/")):
            bases = [posixpath.normpath(prefix + specifier[2:]) for prefix in ("", "src/")]  # the common `paths` alias; a tsconfig is not read
        else:
            return None
        for base in bases:
            for tail in ("", ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", "/index.ts", "/index.tsx", "/index.js"):
                if base + tail in self.structures:
                    return base + tail
        return None

    def imported_name(self, file: str, local: str) -> tuple[str, str] | None:
        """The repo file and name behind a name this file imports with `from x import name` (one hop; the caller repeats for re-exports)."""
        r = self._binding(file, local)
        if r is None or r.imp.form != "member" or not r.imp.imported_name:
            return None
        if file.endswith(_JS_SUFFIXES):
            target = self._js_file(file, r.imp.specifier)
            return (target, r.imp.imported_name) if target and r.imp.imported_name != "default" else None
        if r.origin != "in_repo":
            return None
        module = self._absolute(file, r.imp.specifier, r.imp.relative)
        target = self._file_for(module, file) if module else None
        return (target, r.imp.imported_name) if target else None

    def _in_repo(self, file: str, r: ResolvedImport, rest: list[str]) -> str | None:
        """The definition an in-repo import plus an attribute chain names, following re-exports."""
        imp = r.imp
        module = self._absolute(file, imp.specifier, imp.relative)
        if module is None:
            return None
        if imp.form == "member" and imp.imported_name:
            names = [imp.imported_name, *rest]
        elif imp.local_name == imp.specifier.split(".")[0] and not imp.relative:
            module, names = imp.local_name, list(rest)  # `import a.b` binds `a`; the chain says `.b.f`
        else:
            names = list(rest)
        for _ in range(6):
            parts = module.split(".") + names
            prefix = next((i for i in range(len(parts), 0, -1) if self._file_for(".".join(parts[:i]), file) is not None), None)
            if prefix is None or prefix == len(parts):
                return None
            mod_file = self._file_for(".".join(parts[:prefix]), file) or ""
            did = f"{mod_file}::{'.'.join(parts[prefix:])}"
            if did in self.defs:
                return did
            again = self._binding(mod_file, parts[prefix])  # a re-export, e.g. in a package __init__
            if again is None or again.origin != "in_repo":
                return None
            nxt = self._absolute(mod_file, again.imp.specifier, again.imp.relative)
            if nxt is None:
                return None
            module, file = nxt, mod_file
            head = [again.imp.imported_name] if again.imp.form == "member" and again.imp.imported_name else []
            names = head + parts[prefix + 1 :]
        return None

    def _absolute(self, file: str, specifier: str, relative: bool) -> str | None:
        if not relative:
            return specifier
        dots = len(specifier) - len(specifier.lstrip("."))
        here = self.module_of.get(file)
        if here is None:
            return None
        package = here if PurePosixPath(file).name == "__init__.py" else here.rpartition(".")[0]
        parts = package.split(".") if package else []
        if dots - 1 > len(parts):
            return None
        base = parts[: len(parts) - (dots - 1)]
        rest = specifier.lstrip(".")
        return ".".join(base + ([rest] if rest else []))

    def _bound_locally(self, scope: str, name: str) -> bool:
        d = self.defs.get(scope)
        while d is not None and d.kind != "module":
            if d.kind == "function" and (any(p.name == name for p in d.params) or name in self.structures[d.file].locals.get(d.id, frozenset())):
                return True
            d = self.defs.get(d.parent) if d.parent else None
        return False

    def _method_owner(self, scope: str, base: str) -> str | None:
        """The class whose instance `base` is, when base is the first parameter of a method."""
        d = self.defs.get(scope)
        while d is not None and d.kind == "function" and not d.is_method:
            d = self.defs.get(d.parent) if d.parent else None
        if d is None or not d.is_method or d.is_static or not d.params or d.params[0].name != base:
            return None
        return d.parent

    def _lookup_method(self, class_id: str, name: str) -> str | None:
        for cid in [class_id, *self.supers.get(class_id, [])]:
            found = self.methods.get(cid, {}).get(name)
            if found is not None:
                return found
        return None

    # ------------------------------------------------------------------ pass 1b: language server

    def resolve_with_server(self, exe: Path, root: Path, stats: ResolveStats, ask: Callable[[Path, Path, dict[str, str], list[Query]], ServerAnswers] | None = None) -> None:
        """JS/TS calls the syntax pass could not place: ask the TypeScript server for the definition
        of the called name, and keep answers that land on a function or class header in the repo."""
        pending: list[tuple[CallSite, Query]] = []
        texts: dict[str, str] = {}
        # A call by name can only reach a repo function of that name. Asking about `array.push()` or
        # `str.startsWith()` is wasted: the answer is never in the repo.
        names = {d.name for d in self.defs.values() if d.kind in ("function", "class")}
        for site in self.sites:
            if site.key in self.targets or site.key in self.external or site.decorator:
                continue
            if site.callee_name is not None and site.callee_name not in names:
                continue
            pf = self.parsed[site.file]
            if pf.language not in JS_FAMILY:
                continue
            callee = pf.root.descendant_for_byte_range(site.callee.start_byte, site.callee.end_byte)
            while callee is not None and (callee.start_byte, callee.end_byte) != (site.callee.start_byte, site.callee.end_byte) and callee.parent is not None:
                callee = callee.parent
            name = callee.child_by_field_name("property") if callee is not None and callee.type == "member_expression" else callee
            if name is None or name.type not in ("identifier", "property_identifier"):
                continue
            text = texts.setdefault(site.file, pf.source.decode("utf-8", errors="replace"))
            line_text = text.splitlines()[name.start_point[0]] if name.start_point[0] < len(text.splitlines()) else ""
            pending.append((site, Query(site.file, name.start_point[0], utf16_column(line_text, name.start_point[1]))))
        if not pending:
            return
        stats.ts_queries = min(len(pending), MAX_QUERIES)
        answers = (ask or ask_definitions)(exe, root, {f: texts[f] for f in {q.file for _, q in pending}}, [q for _, q in pending])
        stats.ts_version = answers.version
        stats.ts_failed = len(answers.failures)
        stats.failures.extend(answers.failures[:3])
        for i, locations in answers.locations.items():
            site = pending[i][0]
            found: list[Resolved] = []
            for loc in locations[:5]:
                d = self._header_at(loc.file, loc.line + 1, loc.character)
                if d is not None:
                    kind = "constructor" if d.kind == "class" else "call"
                    found.append((d.id, kind, "types", CONFIDENCE["server"]))
            if found:
                self.targets[site.key] = found
                self.reason.pop(site.key, None)
                stats.ts_resolved += 1

    def _header_at(self, file: str, line: int, character: int) -> Definition | None:
        """The function or class whose own name is written at this position (not a parameter or a
        variable that happens to sit on the same line)."""
        fs, pf = self.structures.get(file), self.parsed.get(file)
        if fs is None or pf is None:
            return None
        lines = pf.source.decode("utf-8", errors="replace").splitlines()
        if line > len(lines):
            return None
        tail = lines[line - 1].encode("utf-16-le")[2 * character :].decode("utf-16-le", errors="ignore")
        word = re.match(r"[\w$]+", tail)
        if word is None:
            return None
        here = [d for d in fs.definitions if d.kind in ("function", "class") and d.start_line == line and d.name == word.group(0)]
        return min(here, key=lambda d: d.end_byte - d.start_byte) if here else None

    # ------------------------------------------------------------------ pass 2: flow

    def resolve_flow(self) -> None:
        stores, adders = build_store_index(self.structures.values())
        methods_by_name: dict[str, set[str]] = defaultdict(set)
        for members in self.methods.values():
            for name, mid in members.items():
                methods_by_name[name].add(mid)
        index = FlowIndex(
            defs=self.defs, parsed=self.parsed, structures=self.structures, refs=self.refs, fields=self.fields,
            call_targets=lambda file, end: [t[0] for t in self.targets.get((file, end, False), ())],
            incoming={}, related_classes=self._related,
            field_order={cid: c.fields for cid, c in self.class_fact.items() if c.fields},
            constructions={}, stores_by_name=stores, calls_by_verb=adders,
            untyped={(f, a, b) for f, ff in (self.facts.files.items() if self.facts else ()) for a, b in ff.untyped},
            typed_files=set(self.facts.files) if self.facts else set(), methods_by_name=dict(methods_by_name),
        )  # fmt: skip
        index.field_owners = self._field_owners(ValueFinder(index), stores)
        self.index = index
        finder = ValueFinder(index)
        for _ in range(3):  # a callback resolved in one round can expose another in the next
            index.incoming, index.constructions = self._incoming()
            finder = ValueFinder(index)
            changed = False
            for site in self.sites:
                key = site.key
                if key in self.targets or key in self.external or self.parsed[site.file].language != "python":
                    continue
                how, found = finder.callee_values(site)
                kind = "decorator" if site.decorator else how
                resolved = self._usable(found, kind)
                if resolved:
                    self.targets[key] = resolved
                    self.reason.pop(key, None)
                    changed = True
            if not changed:
                break
        # Repo functions handed to packages: tools, route handlers, callbacks, dependencies.
        for key, ext in list(self.external.items()):
            site = self.site_at[key]
            if self.parsed[site.file].language != "python":
                continue  # handled by the TypeScript/JavaScript resolver
            handed: set[tuple[str, bool]] = set()
            for a in site.arguments:
                if a.keyword not in ("*", "**"):
                    handed |= finder.values_of_expr(site.file, site.caller, a.value.start_byte, a.value.end_byte, a.value.type)
            usable = tuple(sorted({h for h, _ in handed if h in self.defs and self.defs[h].kind in ("function", "class")}))
            if usable:
                self.external[key] = replace(ext, function_args=usable)

    def _usable(self, found: frozenset[tuple[str, bool]], kind: str) -> list[Resolved]:
        """Edges for the values found; a target reached only through a name guess is marked so."""
        exact = {f for f, guessed in found if not guessed}
        out: list[Resolved] = []
        for f in sorted({f for f, _ in found}):
            if f not in self.defs or self.defs[f].kind not in ("function", "class"):
                continue
            if f in exact:
                out.append((f, kind, "flow", CONFIDENCE.get(kind, CONFIDENCE["value"])))
            else:
                out.append((f, kind, "names", CONFIDENCE["guess"]))
        return out

    def _field_owners(self, finder: ValueFinder, stores: dict[str, list[Store]]) -> dict[str, set[str]]:
        """Field name -> the repo classes known (not guessed) to have it."""
        owners: dict[str, set[str]] = defaultdict(set)
        for name, items in stores.items():
            for s in items:
                if s.target_kind == "attribute":
                    owner = finder.store_owner(s)
                    if owner is not None and not owner[1]:
                        owners[name].add(owner[0])
                elif s.target_kind == "name" and s.in_class_body and s.scope in self.defs and self.defs[s.scope].kind == "class":
                    owners[name].add(s.scope)
        for cid, c in self.class_fact.items():
            for name in c.fields or ():
                owners[name].add(cid)
        return dict(owners)

    def _incoming(self) -> tuple[dict[str, list[tuple[CallSite, bool]]], dict[str, list[CallSite]]]:
        incoming: dict[str, list[tuple[CallSite, bool]]] = defaultdict(list)
        constructions: dict[str, list[CallSite]] = defaultdict(list)
        for site in self.sites:
            for did, kind, _, _ in self.targets.get(site.key, ()):
                if kind == "constructor":
                    constructions[did].append(site)
                    init = self._lookup_method(did, "__init__")
                    if init is not None:
                        incoming[init].append((site, True))
                else:
                    bound = site.callee.type == "attribute" and not self._is_class_ref(site)
                    incoming[did].append((site, bound))
        return incoming, constructions

    def _is_class_ref(self, site: CallSite) -> bool:
        base = site.callee_base
        return base is not None and self.refs.get((site.file, base.start_byte, base.end_byte), "") in self.class_fact

    def _related(self, class_id: str) -> set[str]:
        return set(self.supers.get(class_id, [])) | self.subs.get(class_id, set())

    # ------------------------------------------------------------------ pass 3: dynamic dispatch

    def expand_dispatch(self) -> None:
        """A call to `Base.m` may run a subclass's `m`, and a call to a Protocol's method runs an
        implementation's. Not for `super().m()` or `Base.m(self)`, which name one class, nor for
        constructors and other dunder methods, which are reached through a specific class.

        Only classes the receiver can be: when the call is on an object declared as class `R`, the overrides are
        those in `R` and its subclasses, not in every subclass of the class that defines the method (a method
        `BaseCallbackManager` inherits from `BaseCallbackHandler` must not reach every other handler)."""
        for key, resolved in list(self.targets.items()):
            site = self.site_at.get(key)
            if site is not None and (site.callee.text.startswith("super(") or self._is_class_ref(site)):
                continue
            ff = self.facts.files.get(site.file) if (self.facts and site is not None) else None
            fact = ff.calls.get(site.end_byte) if (ff is not None and site is not None) else None
            recv = self.class_id.get(fact.receiver) if (fact is not None and fact.receiver) else None
            can_be = ({recv} | self.subs.get(recv, set())) if recv else None
            extra: list[Resolved] = []
            have = {r[0] for r in resolved}
            for did, kind, method, _ in resolved:
                d = self.defs.get(did)
                if d is None or d.kind != "function" or not d.parent or kind == "constructor" or d.parent not in self.class_fact:
                    continue
                if d.name.startswith("__") and d.name.endswith("__"):
                    continue
                for sub in sorted(self.subs.get(d.parent, ())):
                    if can_be is not None and sub not in can_be:
                        continue
                    m = self.methods.get(sub, {}).get(d.name)
                    if m and m not in have:
                        extra.append((m, "override", method, CONFIDENCE["override"]))
                        have.add(m)
                for impl in sorted(self.implementers.get(d.parent, ())) if recv is None or recv == d.parent else ():
                    m = self._lookup_method(impl, d.name)
                    if m and m not in have:
                        extra.append((m, "implementation", method, CONFIDENCE["implementation"]))
                        have.add(m)
            if extra:
                self.targets[key] = resolved + extra

    # ------------------------------------------------------------------ output

    def result(self, stats: ResolveStats) -> CodeGraph:
        edges: list[CallEdge] = []
        externals: list[ExternalCall] = []
        unresolved: list[Unresolved] = []
        for site in self.sites:
            key = site.key
            stats.call_sites += 1
            if key in self.targets:
                stats.resolved_repo += 1
                for did, kind, method, conf in self.targets[key]:
                    edges.append(CallEdge(site.caller, did, kind, method, conf, site.file, site.start_line, site.end_line, site.start_byte, site.end_byte))
                    stats.edges_by_kind[kind] += 1
            elif key in self.external:
                stats.resolved_external += 1
                ext = self.external[key]
                externals.append(ext)
                for did in ext.function_args:
                    edges.append(CallEdge(site.caller, did, "handed_to", "flow", CONFIDENCE["handed_to"], site.file, site.start_line, site.end_line, site.start_byte, site.end_byte))
                    stats.edges_by_kind["handed_to"] += 1
            else:
                stats.unresolved[self.reason.get(key, "unknown")] += 1
                unresolved.append(Unresolved(site, self.reason.get(key, "unknown")))
        return CodeGraph(
            self.defs, edges, externals, stats, structures=self.structures, parsed=self.parsed,
            flow=getattr(self, "index", None), site_targets={k: [t[0] for t in v] for k, v in self.targets.items()},
            sites=self.sites, js_names=self.js, unresolved=unresolved, imported_name=self.imported_name,
        )  # fmt: skip


def build_code_graph(
    root: Path,
    files: list[str],
    inventory: Inventory,
    work_dir: Path,
    use_types: bool = True,
    timeout: float | None = None,
    ts_server: Callable[[], Path | None] | None = None,
) -> CodeGraph:
    """Call graph for the repo's Python, TypeScript and JavaScript files (tests and vendored code left out)."""
    stats = ResolveStats()
    clock = PhaseClock()
    sources: dict[str, bytes] = {}
    js_sources: dict[str, bytes] = {}
    kept = package_bin_files(root, files)
    for rel in sorted(files):
        language = language_for(rel)
        if language is None or classify(rel, kept)[0] == "vendored" or rel.endswith(".pyi") or rel.endswith(".d.ts"):
            continue
        if is_test_path(rel):
            stats.test_files_skipped += 1
            continue
        try:
            data = (root / rel).read_bytes()
        except OSError:
            stats.excluded[rel] = "unreadable"
            continue
        if len(data) > MAX_FILE_BYTES:
            stats.excluded[rel] = "too large"
            continue
        if looks_generated(data):
            stats.excluded[rel] = "minified or bundled code"
            continue
        (sources if language == "python" else js_sources)[rel] = data
    stats.python_files, stats.js_files = len(sources), len(js_sources)
    clock.mark("read files")
    modules = python_modules(sources, (r.imp for r in inventory.imports))
    groups = partition(modules)
    # mypy runs in its own process and needs only the sources, so it is started first and works while this process
    # parses: the two used to run one after the other. Its phase below is then only the wait that is left.
    types_job: Future[MypyFacts] | None = None
    waiter = ThreadPoolExecutor(max_workers=1)
    if use_types and sources:
        budget = timeout if timeout is not None else max(120.0, 0.5 * len(sources))
        types_job = waiter.submit(run_mypy, sources, modules, work_dir, budget, groups=groups)
    try:
        parsed = {f: pf for f, data in {**sources, **js_sources}.items() if (pf := parse_source(f, data)) is not None}
        structures = {f: python_structure(pf) if pf.language == "python" else js_structure(pf) for f, pf in parsed.items()}
        clock.mark("parse and structure")
        facts: MypyFacts | None = types_job.result() if types_job is not None else None
    finally:
        waiter.shutdown(wait=True)
    if facts is not None:
        stats.typed_files = len(facts.files)
        stats.excluded.update(facts.excluded)
        stats.seconds_types = round(facts.seconds, 2)
        stats.mypy_version = facts.version
        stats.failures = facts.failures
    clock.mark("mypy")
    resolver = _Resolver(structures, parsed, modules, facts, inventory, groups, read_aliases(root, files) if js_sources else [])
    resolver.resolve_direct()
    clock.mark("resolve by names and imports")
    if js_sources and ts_server is not None:
        try:
            exe = ts_server()
        except BinaryError as exc:
            exe = None
            stats.failures.append(f"typescript server unavailable, names only: {exc}"[:200])
        if exe is not None:
            resolver.resolve_with_server(exe, root, stats)
    clock.mark("TypeScript server")
    resolver.resolve_flow()
    resolver.expand_dispatch()
    clock.mark("flow and dispatch")
    out = resolver.result(stats)
    stats.timings = dict(clock.seconds)
    return out


def typed_uses(code_graph: CodeGraph, inventory: Inventory) -> list[UseSite]:
    """Package calls the call graph found, as inventory use sites (bound to an import of that
    package in the calling file), so classification can quote them."""
    bindings: dict[tuple[str, str], int] = {}
    for r in inventory.imports:
        if r.origin == "third_party" and r.package and r.ecosystem:
            key = (r.imp.file, f"{r.ecosystem}:{r.package}")
            if key not in bindings or not r.imp.lazy:
                bindings[key] = r.index
    out: list[UseSite] = []
    for x in code_graph.externals:
        index = bindings.get((x.file, x.package or ""))
        if index is None:
            continue
        out.append(UseSite(
            file=x.file, binding=index, name=x.symbol.rsplit(".", 1)[-1], kind="call", via="instance",
            chain=x.symbol, symbol=x.caller.split("::", 1)[1], start_line=x.start_line, end_line=x.end_line,
            start_byte=x.start_byte, end_byte=x.end_byte,
        ))  # fmt: skip
    return out


__all__ = ["CallEdge", "CodeGraph", "ExternalCall", "ResolveStats", "Unresolved", "build_code_graph", "typed_uses"]
