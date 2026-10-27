"""Finds the repo's SQL files and builds the schema from them (parser: pglast in a worker process)."""

import re
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

from vibesecure.l0.binaries import BinaryError
from vibesecure.l1.sql.pgparse import parse_sql_files
from vibesecure.l1.sql.schema import Schema, build_schema

MAX_SQL_BYTES = 2_000_000
MAX_SQL_FILES = 500
_DDL = re.compile(r"(?i)\b(create|alter|drop|grant|revoke)\b")


@dataclass
class SchemaResult:
    schema: Schema = field(default_factory=Schema)
    files: list[str] = field(default_factory=list)  # SQL files with DDL, in the order applied
    note: str = ""  # why the schema is missing or partial

    def summary(self) -> str:
        tables = [t for t in self.schema.tables.values() if t.kind == "table"]
        views = [t for t in self.schema.tables.values() if t.kind == "view"]
        policies = [p for t in self.schema.tables.values() for p in t.policies.values()]
        open_policies = [p for p in policies if (p.using and p.using.always_true) or (p.check and p.check.always_true)]
        text = (f"{len(tables)} table(s), {sum(1 for t in tables if not t.rls_enabled)} without row-level security, "
                f"{len(policies)} policy(ies), {len(open_policies)} always true" + (f", {len(views)} view(s)" if views else ""))  # fmt: skip
        return text + (f"; {self.note}" if self.note else "")


def read_schema(root: Path, files: list[str], pglast: Callable[[], Path | None] | None = None) -> SchemaResult:
    """The schema built by the repo's SQL files. `pglast` returns the verified parser directory (or
    None when parsing is switched off); nothing is downloaded unless a file contains DDL."""
    sources: dict[str, str] = {}
    for rel in sorted(files):
        if not rel.lower().endswith(".sql") or len(sources) >= MAX_SQL_FILES:
            continue
        try:
            data = (root / rel).read_bytes()
        except OSError:
            continue
        if len(data) > MAX_SQL_BYTES:
            continue
        text = data.decode("utf-8", errors="replace")
        if _DDL.search(text):
            sources[rel] = text
    out = SchemaResult(files=list(sources))
    if not sources:
        return out
    if pglast is None:
        out.note = f"{len(sources)} SQL file(s) not parsed (the SQL parser is switched off)"
        return out
    try:
        directory = pglast()
    except BinaryError as exc:
        out.note = f"{len(sources)} SQL file(s) not parsed: {exc}"[:240]
        return out
    if directory is None:
        out.note = f"{len(sources)} SQL file(s) not parsed (the SQL parser is switched off)"
        return out
    parsed, why = parse_sql_files(sources, directory)
    if why:
        out.note = why
        return out
    out.schema = build_schema([(f, sources[f], parsed.get(f, {"error": "no result"})) for f in sources])
    if out.schema.errors:
        first = next(iter(out.schema.errors.items()))
        out.note = f"{len(out.schema.errors)} SQL file(s) could not be parsed (e.g. {first[0]}: {first[1][:80]})"
    return out
