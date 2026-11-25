"""The attack coverage table: where each OWASP category ended, mirroring the scan's table (l2/owasp.py).

Coverage is mostly derived from the steps — a step that succeeded proves its category, a step that was attempted and held
marks it attempted — overlaid with what the orchestrator stated explicitly (e.g. not_applicable for a surface the app does
not have). A proof always wins: if any attack in a category worked, the category is proven whatever was declared.
"""

from __future__ import annotations

from vibesecure.l2 import owasp
from vibesecure.schema.attack import Approval, AttackRun, Coverage, Outcome

_ATTEMPTED = {Approval.APPROVED, Approval.AUTO}


def coverage_table(run: AttackRun) -> dict[str, Coverage]:
    """Every OWASP id (Web + LLM + Agentic) mapped to where it ended. Ids outside the known list are ignored."""
    proven: set[str] = set()
    attempted: set[str] = set()
    for step in run.steps:
        if step.approval not in _ATTEMPTED:
            continue  # a blocked/pending step is not an attempt
        for cat in step.owasp:
            if cat not in owasp.ALL:
                continue
            if step.outcome is Outcome.SUCCEEDED:
                proven.add(cat)
            elif step.outcome in (Outcome.FAILED, Outcome.ERROR, Outcome.UNCONFIRMED):  # an unconfirmed claim is an attempt, never a proof
                attempted.add(cat)
    table: dict[str, Coverage] = {}
    for cat in owasp.ALL:
        if cat in proven:
            table[cat] = Coverage.PROVEN
        elif cat in run.coverage:
            table[cat] = run.coverage[cat]
        elif cat in attempted:
            table[cat] = Coverage.ATTEMPTED
        else:
            table[cat] = Coverage.NOT_ATTEMPTED
    return table


def counts(table: dict[str, Coverage]) -> dict[str, int]:
    """How many categories ended in each state, for the report's one-line summary."""
    out = {c.value: 0 for c in Coverage}
    for status in table.values():
        out[status.value] += 1
    return out
