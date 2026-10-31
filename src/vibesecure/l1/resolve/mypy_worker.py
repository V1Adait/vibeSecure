"""Worker process: type-check the repo's Python files with mypy and report what calls resolve to.

Started by `vibesecure.l1.resolve.python` as `python -I -m vibesecure.l1.resolve.mypy_worker
REQUEST RESPONSE`, in an empty working directory inside our cache. It runs in its own process so
that a mypy crash, a hang or a memory blow-up on a hostile file only loses this step.

Nothing from the repo is executed or imported. mypy gets the file text from the request (it reads
nothing from the repo), no config file, no plugins, no site-packages and no cache; `# mypy:`
comments in the files are blanked so a file cannot change the options for itself.

Output, per file: one record per call (what it resolves to, or why it does not), the expressions
that refer to a function or class without calling it, and attribute accesses that read a field of
a repo class. Positions are mypy's: 1-based line, 0-based column in UTF-8 bytes.

Third-party packages are never installed, so mypy sees their names as "unimported" values. A call
into one is reported with the import it came from and the attribute chain after it, so the main
process can attribute `deps.llm.astream(...)` to the package that `BaseChatModel` was imported from.
"""

import ast
import json
import os
import re
import sys
import time
from collections.abc import Iterator, Sequence
from pathlib import Path
from typing import Any

from mypy import build
from mypy.errors import CompileError
from mypy.modulefinder import BuildSource
from mypy.nodes import (
    AssignmentStmt,
    Block,
    CallExpr,
    ClassDef,
    Decorator,
    Expression,
    ForStmt,
    FuncDef,
    IfStmt,
    IndexExpr,
    MatchStmt,
    MemberExpr,
    MypyFile,
    NameExpr,
    OpExpr,
    OverloadedFuncDef,
    RefExpr,
    Statement,
    SuperExpr,
    SymbolNode,
    TryStmt,
    TupleExpr,
    TypeInfo,
    Var,
    WhileStmt,
    WithStmt,
)
from mypy.options import Options
from mypy.server.subexpr import get_subexpressions
from mypy.subtypes import is_subtype
from mypy.types import (
    AnyType,
    CallableType,
    Instance,
    NoneType,
    Overloaded,
    ProperType,
    Type,
    TypeOfAny,
    TypeType,
    UnboundType,
    UnionType,
    get_proper_type,
)
from mypy.typevars import fill_typevars
from mypy.version import __version__ as MYPY_VERSION

PROTOCOL = 1
_INLINE_CONFIG = re.compile(r"^[ \t]*#[ \t]*mypy:.*$", re.MULTILINE)
_MAX_RETRIES = 3
_WRAPPERS = frozenset({"Optional", "Annotated", "Union", "Final", "ClassVar", "Required", "NotRequired", "ReadOnly"})

Span = list[int]
Json = dict[str, Any]


def _options(python_version: tuple[int, int]) -> Options:
    o = Options()
    o.python_version = python_version
    o.incremental = False
    o.cache_dir = os.devnull
    o.export_types = True  # keep every module's expression types after checking
    o.preserve_asts = True  # keep the trees, and check bodies mypy would otherwise skip
    o.check_untyped_defs = True  # unannotated functions are checked too
    o.ignore_missing_imports = True  # third-party packages are not installed, by design
    o.follow_imports = "silent"
    o.no_site_packages = True
    o.python_executable = None  # never start an interpreter to find site-packages
    o.namespace_packages = True
    o.plugins = []
    o.mypy_path = []
    o.show_traceback = True
    return o


def _blank_inline_config(text: str) -> str:
    # A whole-line `# mypy: ...` comment becomes `#`: line numbers and other lines' columns stay put.
    return _INLINE_CONFIG.sub("#", text)


def _span(e: Expression) -> Span | None:
    if e.end_line is None or e.end_column is None or e.line < 1:
        return None
    return [e.line, e.column, e.end_line, e.end_column]


def _blocks(s: Statement) -> Iterator[Block]:
    """The statement blocks directly inside a compound statement."""
    if isinstance(s, IfStmt):
        yield from s.body
        if s.else_body is not None:
            yield s.else_body
    elif isinstance(s, (WhileStmt, ForStmt)):
        yield s.body
        if s.else_body is not None:
            yield s.else_body
    elif isinstance(s, TryStmt):
        yield s.body
        yield from s.handlers
        if s.else_body is not None:
            yield s.else_body
        if s.finally_body is not None:
            yield s.finally_body
    elif isinstance(s, WithStmt):
        yield s.body
    elif isinstance(s, MatchStmt):
        yield from s.bodies
    elif isinstance(s, Block):
        yield s


def _functions(s: Statement) -> list[FuncDef]:
    if isinstance(s, FuncDef):
        return [s]
    if isinstance(s, Decorator):
        return [s.func]
    if isinstance(s, OverloadedFuncDef):
        out = [i.func if isinstance(i, Decorator) else i for i in s.items]
        if s.impl is not None:
            out.append(s.impl.func if isinstance(s.impl, Decorator) else s.impl)
        return [f for f in out if isinstance(f, FuncDef)]
    return []


class _Facts:
    def __init__(self, result: build.BuildResult, ours: dict[str, str]) -> None:
        self.types: dict[Expression, Type] = result.types
        self.graph = result.graph
        self.ours = ours  # module -> path, for the modules we were asked to analyse
        self.modules = set(result.graph)
        self.class_names: set[str] = set()  # filled by classes(), which runs first
        # Annotations as written, for variables whose annotation mypy could not use (an alias of
        # an unimported class is a plain variable to mypy, so `db: Db` ends up as an error type).
        self.declared: dict[int, tuple[str, Type]] = {}
        # Module-level assignments, to follow `Db = repo.Db` and `Db = asyncpg.Connection | ...`.
        self.assigned: dict[str, tuple[str, Expression]] = {}
        self.values: dict[int, Expression] = {}  # id(Var) -> the first value assigned to it
        for module in ours:
            state = result.graph.get(module)
            if state is not None and state.tree is not None:
                self._scan(module, state.tree.defs, top=True)

    def _scan(self, module: str, stmts: Sequence[Statement], top: bool) -> None:
        for s in stmts:
            if isinstance(s, AssignmentStmt):
                # The value assigned to each variable or field, also through tuple targets
                # (`self.model, _ = initialize_model(...)`), for when mypy's type for it is lost.
                for lv in s.lvalues:
                    for target in lv.items if isinstance(lv, TupleExpr) else [lv]:
                        var = target.node if isinstance(target, RefExpr) else None
                        if isinstance(target, MemberExpr) and var is None:
                            fv = self._field_var(target)
                            var = fv[1] if fv is not None else None
                        if isinstance(var, Var):
                            self.values.setdefault(id(var), s.rvalue)
                if s.unanalyzed_type is not None:
                    for lv in s.lvalues:
                        if isinstance(lv, RefExpr) and isinstance(lv.node, Var):
                            self.declared[id(lv.node)] = (module, s.unanalyzed_type)
                if top and len(s.lvalues) == 1 and isinstance(s.lvalues[0], NameExpr):
                    self.assigned[f"{module}.{s.lvalues[0].name}"] = (module, s.rvalue)
            elif isinstance(s, (FuncDef, Decorator, OverloadedFuncDef)):
                for fn in _functions(s):
                    for arg in fn.arguments:
                        if arg.type_annotation is not None:
                            self.declared[id(arg.variable)] = (module, arg.type_annotation)
                    self._scan(module, fn.body.body, top=False)
            elif isinstance(s, ClassDef):
                self._scan(module, s.defs.body, top=False)
            else:
                for block in _blocks(s):
                    self._scan(module, block.body, top)

    # ------------------------------------------------------------------ naming

    def split(self, fullname: str) -> tuple[str, str] | None:
        """('pkg.mod', 'Class.method') for a fullname, using the longest known module prefix."""
        parts = fullname.split(".")
        for i in range(len(parts) - 1, 0, -1):
            mod = ".".join(parts[:i])
            if mod in self.modules:
                return mod, ".".join(parts[i:])
        return None

    def target(self, node: object, here: str) -> Json | None:
        """Where a function or class is defined: {"m": module, "q": qualname or None, "l": line}."""
        kind = "function"
        if isinstance(node, Decorator):
            node = node.func
        elif isinstance(node, OverloadedFuncDef):
            impl = node.impl
            first = node.items[0] if node.items else None
            node = impl if impl is not None else first
            if isinstance(node, Decorator):
                node = node.func
        if isinstance(node, TypeInfo):
            kind = "class"
            line = node.defn.line
        elif isinstance(node, FuncDef):
            line = node.line
        else:
            return None
        split = self.split(node.fullname) if "." in node.fullname else None
        if split is None:
            # A function defined inside another function has no module-level name: it is local
            # to the file being read.
            return {"m": here, "q": None, "l": line, "k": kind, "n": node.name}
        return {"m": split[0], "q": split[1], "l": line, "k": kind, "n": node.name}

    # ------------------------------------------------------------------ types

    def proper(self, e: Expression) -> ProperType | None:
        t = self.types.get(e)
        return get_proper_type(t) if t is not None else None

    def targets_of_type(self, pt: ProperType | None, here: str, depth: int = 0) -> list[Json]:
        if pt is None or depth > 4:
            return []
        out: list[Json] = []
        if isinstance(pt, CallableType):
            if pt.is_type_obj():
                t = self.target(pt.type_object(), here)
                if t is not None:
                    out.append({**t, "ctor": True})
            elif isinstance(pt.definition, SymbolNode):
                t = self.target(pt.definition, here)
                if t is not None:
                    out.append(t)
        elif isinstance(pt, Overloaded):
            for variant in pt.items:
                out += self.targets_of_type(variant, here, depth + 1)
        elif isinstance(pt, UnionType):
            for member in pt.items:
                pi = get_proper_type(member)
                if not isinstance(pi, NoneType):
                    out += self.targets_of_type(pi, here, depth + 1)
        elif isinstance(pt, TypeType) and isinstance(pt.item, Instance):
            t = self.target(pt.item.type, here)
            if t is not None:
                out.append({**t, "ctor": True})
        elif isinstance(pt, Instance):
            call = pt.type.get_method("__call__")
            if call is not None and pt.type.fullname not in ("builtins.function", "builtins.type"):
                t = self.target(call, here)
                if t is not None:
                    out.append({**t, "dunder_call": True})
        seen: set[tuple[Any, ...]] = set()
        unique = []
        for t in out:
            key = (t["m"], t["q"], t["l"])
            if key not in seen:
                seen.add(key)
                unique.append(t)
        return unique

    # ------------------------------------------------------------------ calls into packages

    @staticmethod
    def _unimported(t: Type | None) -> tuple[str, bool] | None:
        """(import name, is the value itself) when a type is mypy's Any for an unimported name."""
        pt = get_proper_type(t) if t is not None else None
        root = pt
        while isinstance(root, AnyType) and root.type_of_any == TypeOfAny.from_another_any and root.source_any:
            root = root.source_any
        if isinstance(root, AnyType) and root.type_of_any == TypeOfAny.from_unimported_type and root.missing_import_name:
            return root.missing_import_name, root is pt
        return None

    def static_origin(self, module: str, e: Expression | Type, depth: int = 0) -> Json | None:
        """The unimported name an expression or written annotation stands for, without types.

        Follows module-level aliases across modules: `Db = repo.Db`, `Db = asyncpg.Connection | X`,
        `Optional[Db]`, `Annotated[Client, ...]`.
        """
        if depth > 10:
            return None
        if isinstance(e, UnboundType):
            if e.name.split(".")[-1] in _WRAPPERS and e.args:
                return self.static_origin(module, e.args[0], depth + 1)
            return self._dotted_origin(module, e.name, depth + 1)
        if isinstance(e, UnionType):
            for item in e.items:
                if not (isinstance(item, UnboundType) and item.name == "None"):
                    found = self.static_origin(module, item, depth + 1)
                    if found is not None:
                        return found
            return None
        if isinstance(e, NameExpr):
            return self._node_origin(e.node, [], depth + 1)
        if isinstance(e, MemberExpr):
            # `asyncpg.Connection`: the origin of `asyncpg` plus `.Connection`. Only when the base
            # is not an unimported name (`repo.Db`, a variable in another repo module) is the
            # member's own definition followed.
            base = self.static_origin(module, e.expr, depth + 1)
            if base is not None:
                return {"name": base["name"], "chain": base["chain"] + ["." + e.name]}
            return self._node_origin(e.node, [], depth + 1) if isinstance(e.node, Var) else None
        if isinstance(e, OpExpr) and e.op == "|":
            return self.static_origin(module, e.left, depth + 1) or self.static_origin(module, e.right, depth + 1)
        if isinstance(e, IndexExpr):
            index = e.index.items[0] if isinstance(e.index, TupleExpr) and e.index.items else e.index
            return self.static_origin(module, index, depth + 1)
        return None

    def _node_origin(self, node: SymbolNode | None, chain: list[str], depth: int) -> Json | None:
        if isinstance(node, Var):
            # An alias (`Db = asyncpg.Connection | ...`) says more than its inferred type, which
            # is only "something made from asyncpg".
            value = self.assigned.get(node.fullname)
            if value is not None:
                found = self.static_origin(value[0], value[1], depth + 1)
                if found is not None:
                    return {"name": found["name"], "chain": found["chain"] + chain}
            hit = self._unimported(node.type)
            if hit is not None:
                return {"name": hit[0], "chain": chain}
        return None

    def _dotted_origin(self, module: str, dotted: str, depth: int) -> Json | None:
        state = self.graph.get(module)
        if state is None or state.tree is None:
            return None
        first, *rest = dotted.split(".")
        sym = state.tree.names.get(first)
        node = sym.node if sym is not None else None
        if isinstance(node, MypyFile) and rest:
            return self._dotted_origin(node.fullname, ".".join(rest), depth + 1)
        return self._node_origin(node, ["." + r for r in rest], depth + 1)

    def _assigned_value(self, e: RefExpr) -> Expression | None:
        var: SymbolNode | None = e.node
        if isinstance(e, MemberExpr) and var is None:
            fv = self._field_var(e)
            var = fv[1] if fv is not None else None
        return self.values.get(id(var)) if isinstance(var, Var) else None

    def _declared_origin(self, e: Expression) -> Json | None:
        var: SymbolNode | None = None
        if isinstance(e, NameExpr):
            var = e.node
        elif isinstance(e, MemberExpr):
            f = self._field_var(e)
            var = f[1] if f is not None else None
        if not isinstance(var, Var):
            return None
        written = self.declared.get(id(var))
        return self.static_origin(written[0], written[1]) if written is not None else None

    def _inherited_origin(self, e: MemberExpr) -> Json | None:
        """`patch.model_dump` where Patch subclasses an unimported class and does not define it."""
        base = self.proper(e.expr)
        if not isinstance(base, Instance) or not base.type.fallback_to_any or base.type.get(e.name) is not None:
            return None
        for info in base.type.mro:
            for b in info.defn.base_type_exprs:
                found = self.static_origin(info.module_name, b)
                if found is not None:
                    return {"name": found["name"], "chain": found["chain"] + ["." + e.name]}
        return None

    def origin(self, e: Expression, depth: int = 0) -> Json | None:
        """For a call into a package mypy could not see: the import it came from and the chain after it.

        `deps.llm.astream` where `llm: BaseChatModel` gives {"name": "<module>.BaseChatModel",
        "chain": [".astream"]}. When the chain passes through a value made from the import
        (`llm = deps.llm.bind_tools(...)`, then `llm.astream`), the part after that value is kept
        and `derived` is set.
        """
        chain: list[str] = []
        cur: Expression = e
        fallback: Json | None = None
        for _ in range(40):
            # The annotation as written comes first: `db: Db` with `Db = asyncpg.Connection | ...`
            # says Connection, where the type mypy kept only says "something from asyncpg".
            found = self._declared_origin(cur)
            if found is not None:
                return {"name": found["name"], "chain": found["chain"] + list(reversed(chain)), "derived": False}
            hit = self._unimported(self.types.get(cur))
            if hit is not None:
                if hit[1]:
                    return {"name": hit[0], "chain": list(reversed(chain)), "derived": False}
                # Made from the import somewhere earlier: keep looking for the import itself, and
                # fall back to the deepest such value if the chain ends at a variable.
                fallback = {"name": hit[0], "chain": list(reversed(chain)), "derived": True}
            found = self._inherited_origin(cur) if isinstance(cur, MemberExpr) else None
            if found is not None:
                return {"name": found["name"], "chain": found["chain"] + list(reversed(chain)), "derived": False}
            if fallback is None and depth < 4 and isinstance(cur, RefExpr):
                value = self._assigned_value(cur)
                made = self.origin(value, depth + 1) if value is not None else None
                if made is not None:
                    return {"name": made["name"], "chain": made["chain"] + list(reversed(chain)), "derived": True}
            if isinstance(cur, MemberExpr):
                chain.append("." + cur.name)
                cur = cur.expr
            elif isinstance(cur, CallExpr):
                chain.append("()")
                cur = cur.callee
            elif isinstance(cur, IndexExpr):
                chain.append("[]")
                cur = cur.base
            else:
                break
        return fallback

    # ------------------------------------------------------------------ fields

    def _field_var(self, e: MemberExpr) -> tuple[TypeInfo, Var] | None:
        base = self.proper(e.expr)
        infos: list[TypeInfo] = []
        if isinstance(base, Instance):
            infos.append(base.type)
        elif isinstance(base, UnionType):
            infos += [p.type for i in base.items if isinstance(p := get_proper_type(i), Instance)]
        for info in infos:
            sym = info.get(e.name)
            node = sym.node if sym is not None else None
            if isinstance(node, Var) and node.info is not None:
                return info, node
        return None

    def _names_a_definition(self, callee: Expression) -> bool:
        """`obj.method` where `method` is a method of obj's class (not a variable holding a
        function), `Class.method` or `super().method`. Then the callable type comes from the
        class itself."""
        if isinstance(callee, SuperExpr):
            return True
        if not isinstance(callee, MemberExpr) or isinstance(callee.node, Var):
            return False
        return self._field_var(callee) is None

    def field(self, e: Expression) -> Json | None:
        """`obj.attr` where obj is an instance of a repo class and attr is a variable, not a method."""
        if not isinstance(e, MemberExpr):
            return None
        found = self._field_var(e)
        if found is not None and found[1].info.fullname in self.class_names:
            return {"c": found[1].info.fullname, "a": e.name}
        return None

    # ------------------------------------------------------------------ per module

    def module_facts(self, module: str, tree: MypyFile) -> Json:
        calls: list[Json] = []
        refs: list[Json] = []
        fields: list[Json] = []
        untyped: list[Span] = []  # `obj.attr` where mypy has no type for obj (it is Any)
        exprs = get_subexpressions(tree)
        callees = {id(e.callee) for e in exprs if isinstance(e, CallExpr)}
        for e in exprs:
            if isinstance(e, CallExpr):
                fact = self.call_fact(e, module)
                if fact is not None:
                    calls.append(fact)
            if isinstance(e, MemberExpr):
                f = self.field(e)
                s = _span(e)
                if f is not None and s is not None:
                    fields.append({"s": s, **f})
                elif s is not None and isinstance(self.proper(e.expr), AnyType):
                    untyped.append(s)
            if isinstance(e, RefExpr) and id(e) not in callees:
                s = _span(e)
                if s is None:
                    continue
                t = None
                if isinstance(e.node, (FuncDef, Decorator, OverloadedFuncDef, TypeInfo)):
                    t = self.target(e.node, module)
                elif isinstance(e, MemberExpr):
                    pt = self.proper(e)
                    if isinstance(pt, CallableType) and not pt.is_type_obj() and isinstance(pt.definition, FuncDef):
                        t = self.target(pt.definition, module)
                if t is not None:
                    refs.append({"s": s, "t": t})
        return {"calls": calls, "refs": refs, "fields": fields, "untyped": untyped}

    def call_fact(self, e: CallExpr, module: str) -> Json | None:
        s = _span(e)
        if s is None:
            return None
        callee = e.callee
        fact: Json = {"s": s}
        cs = _span(callee)
        if cs is not None:
            fact["cs"] = cs
        node = callee.node if isinstance(callee, RefExpr) else None
        targets: list[Json] = []
        if isinstance(node, TypeInfo):
            t = self.target(node, module)
            if t is not None:
                targets.append({**t, "ctor": True})
        elif isinstance(node, (FuncDef, Decorator, OverloadedFuncDef)):
            t = self.target(node, module)
            if t is not None:
                targets.append(t)
        elif self._names_a_definition(callee):
            targets = self.targets_of_type(self.proper(callee), module)
        else:
            # A function taken out of a variable, field, container or call result: the callable
            # type mypy inferred names one definition even when several values flow there
            # (`PARSERS[kind]` is typed after one of the parsers). Only a declared class or
            # callable object is trusted; the rest is left to the value search.
            pt = self.proper(callee)
            if isinstance(pt, (TypeType, Instance)) or (isinstance(pt, CallableType) and pt.is_type_obj()):
                targets = self.targets_of_type(pt, module)
        if targets:
            fact["t"] = targets
            recv = self.proper(callee.expr) if isinstance(callee, MemberExpr) else None
            if isinstance(recv, Instance) and recv.type.fullname in self.class_names:
                fact["r"] = recv.type.fullname  # the receiver's declared class: a call on it can only reach it and its subclasses
            return fact
        origin = self.origin(callee)
        if origin is not None:
            fact["x"] = origin
            return fact
        f = self.field(callee)
        if f is not None:
            fact["f"] = f
        elif isinstance(callee, NameExpr) and isinstance(node, Var):
            fact["v"] = callee.name
        pt = self.proper(callee)
        fact["why"] = type(pt).__name__ if pt is not None else "untyped"
        return fact

    # ------------------------------------------------------------------ classes

    def classes(self) -> list[Json]:
        found: list[TypeInfo] = []

        def collect(names: Any, prefix: str) -> None:
            for name, sym in names.items():
                node = sym.node
                if isinstance(node, TypeInfo) and node.fullname == f"{prefix}.{name}":
                    found.append(node)
                    collect(node.names, node.fullname)

        for module in self.ours:
            state = self.graph.get(module)
            if state is not None and state.tree is not None:
                collect(state.tree.names, module)
        self.class_names = {i.fullname for i in found}
        out: list[Json] = []
        protocols = [i for i in found if i.is_protocol]
        for info in found:
            t = self.target(info, info.module_name)
            if t is None:
                continue
            entry: Json = {
                **t,
                "fn": info.fullname,
                "p": self.ours.get(info.module_name),
                "mro": [b.fullname for b in info.mro[1:] if b.fullname != "builtins.object"],
                "protocol": info.is_protocol,
                "unresolved_base": info.fallback_to_any,
                "methods": sorted(n for n, s in info.names.items() if isinstance(s.node, (FuncDef, Decorator, OverloadedFuncDef))),
            }
            dc = info.metadata.get("dataclass")
            if isinstance(dc, dict) and isinstance(dc.get("attributes"), list):
                entry["fields"] = [a.get("name") for a in dc["attributes"] if isinstance(a, dict)]
            if not info.is_protocol and protocols:
                me = fill_typevars(info)
                own = {name for base in info.mro for name in base.names}
                impl = []
                for p in protocols:
                    # A class with an unresolved base (pydantic's BaseModel when pydantic is not
                    # installed) passes every subtype check, so the members must really be there.
                    members = set(p.protocol_members)
                    if not members or not members <= own:
                        continue
                    try:
                        if is_subtype(me, fill_typevars(p)):
                            impl.append(p.fullname)
                    except Exception:  # noqa: BLE001 - a subtype check must never end the run
                        continue
                if impl:
                    entry["implements"] = impl
            out.append(entry)
        return out


def _excluded_by_parse(sources: list[Json], python_version: tuple[int, int]) -> dict[str, str]:
    bad: dict[str, str] = {}
    for s in sources:
        try:
            ast.parse(s["text"], filename=s["path"], feature_version=python_version)
        except SyntaxError as exc:
            bad[s["path"]] = f"syntax error at line {exc.lineno}"
        except (ValueError, RecursionError, MemoryError) as exc:
            bad[s["path"]] = f"cannot parse ({exc.__class__.__name__})"
    return bad


def _run_build(sources: list[Json], python_version: tuple[int, int], out: Json) -> None:
    excluded = _excluded_by_parse(sources, python_version)
    for attempt in range(_MAX_RETRIES + 1):
        todo = [s for s in sources if s["path"] not in excluded]
        if not todo:
            break
        started = time.perf_counter()
        bs = [BuildSource(s["path"], s["module"], _blank_inline_config(s["text"])) for s in todo]
        messages: list[str] = []

        def keep(_file: str | None, new: list[str], _serious: bool) -> None:
            messages.extend(new)

        try:
            result = build.build(bs, _options(python_version), flush_errors=keep)
        except CompileError as exc:
            # A blocking error (a syntax mypy rejects, two files claiming one module, a file
            # shadowing the standard library) stops the whole build: drop that file and retry.
            seen = [*exc.messages, *messages]
            blamed = {s["path"] for s in todo if any(m.startswith(s["path"] + ":") for m in seen)}
            if exc.module_with_blocker:
                blamed |= {s["path"] for s in todo if s["module"] == exc.module_with_blocker}
            if not blamed or attempt == _MAX_RETRIES:
                errors = [m for m in seen if ": error:" in m] or seen
                out["failures"].append({"files": len(todo), "error": "; ".join(errors[:3])[:500] or "blocking error"})
                break
            for path in blamed:
                reason = next((m for m in seen if m.startswith(path + ":") and ": error:" in m), "")
                excluded[path] = ("mypy stopped on this file: " + reason)[:300] if reason else "mypy stopped on this file"
            continue
        ours = {s["module"]: s["path"] for s in todo}
        facts = _Facts(result, ours)
        out["classes"] += facts.classes()
        for module, path in ours.items():
            state = result.graph.get(module)
            if state is None or state.tree is None:
                excluded.setdefault(path, "mypy did not analyse this module")
                continue
            out["files"][path] = {"module": module, **facts.module_facts(module, state.tree)}
        out["builds"].append({"files": len(todo), "modules": len(result.graph), "seconds": round(time.perf_counter() - started, 2)})
        break
    out["excluded"] += [{"path": p, "reason": r} for p, r in sorted(excluded.items())]


def main(argv: list[str]) -> int:
    request = json.loads(Path(argv[1]).read_text(encoding="utf-8"))
    if request.get("protocol") != PROTOCOL:
        raise SystemExit("protocol mismatch")
    python_version = (int(request["python_version"][0]), int(request["python_version"][1]))
    out: Json = {"protocol": PROTOCOL, "mypy_version": MYPY_VERSION, "files": {}, "classes": [],
                 "excluded": [], "builds": [], "failures": []}  # fmt: skip
    for sources in request["builds"]:
        _run_build(sources, python_version, out)
    Path(argv[2]).write_text(json.dumps(out), encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.setrecursionlimit(10_000)
    raise SystemExit(main(sys.argv))
