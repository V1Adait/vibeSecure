"""The database schema a repo's migrations build: tables, views, row-level security and policies.

Statements from the parse trees (pgparse.py) are applied in file order, the way the database would
run them: a table is created, row-level security enabled or forced on it, policies added, altered
or dropped, grants and revokes recorded. The end state is what the Supabase/RLS check reads.

Not modelled: `search_path` (the default schema is `public`), functions and triggers, default
privileges (Supabase grants new public tables to `anon` and `authenticated` by default, so a table
is reachable by them unless a REVOKE says otherwise), column-level grants.
"""

from dataclasses import dataclass, field
from typing import Any

DEFAULT_SCHEMA = "public"
ROW_SECURITY = {
    "AT_EnableRowSecurity": ("rls_enabled", True), "AT_DisableRowSecurity": ("rls_enabled", False),
    "AT_ForceRowSecurity": ("rls_forced", True), "AT_NoForceRowSecurity": ("rls_forced", False),
}  # fmt: skip


@dataclass
class Clause:
    """A policy's USING or WITH CHECK expression, reduced to what a security review asks about it."""

    always_true: bool = False
    functions: list[str] = field(default_factory=list)  # `auth.uid`, `auth.jwt`, `is_admin`...
    columns: list[str] = field(default_factory=list)
    subquery: bool = False


@dataclass
class Where:
    file: str
    line: int
    start_byte: int
    end_byte: int


@dataclass
class Policy:
    name: str
    schema: str
    table: str
    command: str  # all, select, insert, update, delete
    permissive: bool
    roles: list[str]  # ["public"] when none are named
    using: Clause | None
    check: Clause | None
    where: Where
    text: str


@dataclass
class Table:
    schema: str
    name: str
    kind: str  # table or view
    columns: list[str]
    where: Where
    rls_enabled: bool = False
    rls_forced: bool = False
    security_invoker: bool | None = None  # views: whether they run with the caller's rights
    granted: set[str] = field(default_factory=set)
    revoked: set[str] = field(default_factory=set)
    policies: dict[str, Policy] = field(default_factory=dict)

    @property
    def key(self) -> str:
        return f"{self.schema}.{self.name}"


@dataclass
class Schema:
    tables: dict[str, Table] = field(default_factory=dict)
    statements: int = 0
    errors: dict[str, str] = field(default_factory=dict)  # file -> why it could not be parsed
    unhandled: dict[str, int] = field(default_factory=dict)  # statement kinds seen and ignored

    def find(self, name: str) -> Table | None:
        """A table by `name` or `schema.name`, in the default schema when none is given."""
        schema, _, rel = name.lower().rpartition(".")
        return self.tables.get(f"{schema or DEFAULT_SCHEMA}.{rel}")


def _name(rel: dict[str, Any]) -> tuple[str, str]:
    return str(rel.get("schemaname") or DEFAULT_SCHEMA).lower(), str(rel["relname"]).lower()


def _strings(items: list[Any]) -> list[str]:
    return [str(i["String"]["sval"]) for i in items if isinstance(i, dict) and "String" in i]


def _walk(node: Any, out: Clause) -> None:
    if isinstance(node, dict):
        if "FuncCall" in node:
            out.functions.append(".".join(_strings(node["FuncCall"].get("funcname", []))).lower())
        elif "ColumnRef" in node:
            out.columns.append(".".join(_strings(node["ColumnRef"].get("fields", []))).lower())
        elif "SubLink" in node:
            out.subquery = True
        for v in node.values():
            _walk(v, out)
    elif isinstance(node, list):
        for v in node:
            _walk(v, out)


def _always_true(expr: Any) -> bool:
    if not isinstance(expr, dict):
        return False
    const = expr.get("A_Const")
    if isinstance(const, dict) and isinstance(const.get("boolval"), dict) and const["boolval"].get("boolval") is True:
        return True
    bool_expr = expr.get("BoolExpr")
    return isinstance(bool_expr, dict) and bool_expr.get("boolop") == "OR_EXPR" and any(_always_true(a) for a in bool_expr.get("args", []))


def clause(expr: Any) -> Clause | None:
    if not expr:
        return None
    out = Clause(always_true=_always_true(expr))
    _walk(expr, out)
    out.functions = sorted(set(out.functions))
    out.columns = sorted(set(out.columns))
    return out


def _roles(specs: list[Any]) -> list[str]:
    names = [str(s["RoleSpec"].get("rolename") or "public").lower() for s in specs if isinstance(s, dict) and "RoleSpec" in s]
    return names or ["public"]


class _Source:
    """One SQL file: converts statement byte offsets to lines and excerpts."""

    def __init__(self, file: str, sql: str) -> None:
        self.file, self.data = file, sql.encode("utf-8")

    def where(self, stmt: dict[str, Any]) -> tuple[Where, str]:
        start, length = int(stmt.get("stmt_location", 0)), int(stmt.get("stmt_len") or len(self.data))
        text = self.data[start : start + length].decode("utf-8", errors="replace")
        lead = 0
        for line in text.splitlines(keepends=True):  # the statement begins after blank lines and comments
            if line.strip() and not line.lstrip().startswith("--"):
                break
            lead += len(line.encode("utf-8"))
        begin = start + lead
        return Where(self.file, self.data.count(b"\n", 0, begin) + 1, begin, start + length), " ".join(text.split())[:400]


def apply(schema: Schema, source: _Source, tree: dict[str, Any]) -> None:
    for stmt in tree.get("stmts", []):
        body = stmt.get("stmt", {})
        if not body:
            continue
        kind, node = next(iter(body.items()))
        where, text = source.where(stmt)
        schema.statements += 1
        if kind == "CreateStmt" and node["relation"].get("relpersistence", "p") == "p":
            s, n = _name(node["relation"])
            cols = [str(e["ColumnDef"]["colname"]) for e in node.get("tableElts", []) if "ColumnDef" in e]
            schema.tables[f"{s}.{n}"] = Table(s, n, "table", cols, where)
        elif kind == "ViewStmt":
            s, n = _name(node["view"])
            view = Table(s, n, "view", [], where, security_invoker=False)
            for opt in node.get("options", []):
                d = opt.get("DefElem", {})
                if str(d.get("defname")) == "security_invoker":
                    arg = d.get("arg", {})
                    view.security_invoker = "String" not in arg or str(arg["String"].get("sval", "true")).lower() in ("true", "on", "1")
                    if "Boolean" in arg:
                        view.security_invoker = bool(arg["Boolean"].get("boolval"))
            schema.tables[view.key] = view
        elif kind == "AlterTableStmt":
            s, n = _name(node["relation"])
            table = schema.tables.get(f"{s}.{n}")
            if table is None:
                continue
            for cmd in node.get("cmds", []):
                c = cmd.get("AlterTableCmd", {})
                sub = str(c.get("subtype"))
                if sub in ROW_SECURITY:
                    setattr(table, ROW_SECURITY[sub][0], ROW_SECURITY[sub][1])
                elif sub == "AT_AddColumn" and "ColumnDef" in c.get("def", {}):
                    table.columns.append(str(c["def"]["ColumnDef"]["colname"]))
                elif sub == "AT_DropColumn" and c.get("name") in table.columns:
                    table.columns.remove(str(c["name"]))
        elif kind == "CreatePolicyStmt":
            s, n = _name(node["table"])
            p = Policy(str(node["policy_name"]), s, n, str(node.get("cmd_name", "all")), bool(node.get("permissive")), _roles(node.get("roles", [])),
                       clause(node.get("qual")), clause(node.get("with_check")), where, text)  # fmt: skip
            if f"{s}.{n}" in schema.tables:
                schema.tables[f"{s}.{n}"].policies[p.name] = p
        elif kind == "AlterPolicyStmt":
            s, n = _name(node["table"])
            existing = schema.tables.get(f"{s}.{n}", Table(s, n, "table", [], where)).policies.get(str(node["policy_name"]))
            if existing is not None:
                if "roles" in node:
                    existing.roles = _roles(node["roles"])
                if "qual" in node:
                    existing.using = clause(node["qual"])
                if "with_check" in node:
                    existing.check = clause(node["with_check"])
        elif kind == "DropStmt":
            remove = str(node.get("removeType"))
            for obj in node.get("objects", []):
                parts = [p.lower() for p in _strings(obj.get("List", {}).get("items", []))]
                if remove in ("OBJECT_TABLE", "OBJECT_VIEW", "OBJECT_MATVIEW") and parts:
                    schema.tables.pop(f"{parts[-2] if len(parts) > 1 else DEFAULT_SCHEMA}.{parts[-1]}", None)
                elif remove == "OBJECT_POLICY" and len(parts) >= 2:
                    table = schema.tables.get(f"{parts[-3] if len(parts) > 2 else DEFAULT_SCHEMA}.{parts[-2]}")
                    if table is not None:
                        table.policies.pop(parts[-1], None)
                        table.policies.pop(next((k for k in table.policies if k.lower() == parts[-1]), ""), None)
        elif kind == "GrantStmt" and str(node.get("objtype")) == "OBJECT_TABLE" and str(node.get("targtype", "ACL_TARGET_OBJECT")) == "ACL_TARGET_OBJECT":
            roles = set(_roles(node.get("grantees", [])))
            for rel in node.get("objects", []):
                if "RangeVar" in rel:
                    s, n = _name(rel["RangeVar"])
                    table = schema.tables.get(f"{s}.{n}")
                    if table is not None:
                        (table.granted if node.get("is_grant") else table.revoked).update(roles)
        elif kind not in ("CreateExtensionStmt", "CommentStmt", "VariableSetStmt", "SelectStmt", "InsertStmt", "UpdateStmt", "DeleteStmt", "TransactionStmt"):
            schema.unhandled[kind] = schema.unhandled.get(kind, 0) + 1


def build_schema(parsed: list[tuple[str, str, dict[str, Any]]]) -> Schema:
    """Apply (file, sql text, result of the worker) in the order given."""
    schema = Schema()
    for file, sql, result in parsed:
        if "tree" in result:
            apply(schema, _Source(file, sql), result["tree"])
        else:
            schema.errors[file] = str(result.get("error", "unknown error"))
    return schema
