"""Run a check's path query over the graph and turn its rows into candidates.

The query is read-only (the store opens the connection `query_only` for it). A row that does not
match the column contract in catalogue_loader.py is an error in the check, reported by name, not a
row to guess at.
"""

import sqlite3
from dataclasses import dataclass, field

from pydantic import JsonValue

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
    # What the engine knows beyond the row: the path that reaches the work, the frames, the status. Copied onto the finding.
    extra: dict[str, JsonValue] = field(default_factory=dict, hash=False, compare=False)


@dataclass
class CandidateRun:
    candidates: list[Candidate] = field(default_factory=list)
    error: str = ""  # the query failed: the check did not run
    unverified: int = 0  # routes the engine could not read well enough to judge: counted, never read as clean
    coverage: str = ""  # what the engine looked at, in words: shown next to the check so "no finding" can be weighed
    met: set[str] = field(default_factory=set)  # repo functions on the paths the engine examined: if one is an unlabelled role candidate, the engine asks for its role (D10 option B)
    blocked: list[tuple[str, str, str]] = field(default_factory=list)  # (function, route, call): an unresolved call the engine met on a path it examined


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
