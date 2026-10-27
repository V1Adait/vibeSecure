"""Run a check's path query over the graph and turn its rows into candidates.

The query is read-only (the store opens the connection `query_only` for it). A row that does not
match the column contract in catalogue_loader.py is an error in the check, reported by name, not a
row to guess at.
"""

import sqlite3
from dataclasses import dataclass, field

from vibesecure.graph.store import GraphStore
from vibesecure.l2.catalogue_loader import COLUMNS, CatalogueError
from vibesecure.schema.catalogue import CheckSpec
from vibesecure.schema.finding import Severity


@dataclass(frozen=True)
class Candidate:
    check: CheckSpec
    subject: str
    related: tuple[str, ...]
    detail: str
    severity: Severity
    confidence: float
    judge: bool


@dataclass
class CandidateRun:
    candidates: list[Candidate] = field(default_factory=list)
    error: str = ""  # the query failed: the check did not run


def run_query(store: GraphStore, spec: CheckSpec) -> CandidateRun:
    out = CandidateRun()
    try:
        rows = store.query(spec.query)
    except sqlite3.Error as exc:
        out.error = f"{type(exc).__name__}: {exc}"[:200]
        return out
    for row in rows:
        if len(row) != len(COLUMNS):
            raise CatalogueError(f"{spec.id}: the query must return {len(COLUMNS)} columns ({', '.join(COLUMNS)}), it returned {len(row)}")
        subject, related, detail, severity, confidence, judge = row
        try:
            sev = Severity(str(severity)) if severity else spec.severity
            conf = max(0.0, min(1.0, float(confidence if confidence is not None else 0.7)))  # type: ignore[arg-type]
        except ValueError as exc:
            raise CatalogueError(f"{spec.id}: bad severity or confidence in a row ({exc})") from exc
        out.candidates.append(Candidate(
            spec, str(subject), tuple(r for r in str(related or "").split(",") if r), str(detail or ""), sev, conf, bool(judge),
        ))  # fmt: skip
    return out
