"""The attack coverage table: where each OWASP category ended, mirroring the scan's table (l2/owasp.py).

Coverage is mostly derived from the steps — a step that succeeded proves its category, a step that was attempted and held
marks it attempted — overlaid with what the orchestrator stated explicitly (e.g. not_applicable for a surface the app does
not have). A proof always wins: if any attack in a category worked, the category is proven whatever was declared.
"""

from __future__ import annotations

from vibesecure.l2 import owasp
from vibesecure.schema.attack import Approval, AttackRun, AttackStep, Coverage, Outcome

_ATTEMPTED = {Approval.APPROVED, Approval.AUTO}


INSTANT_MS = 50  # an answer faster than this, the same every time, means the attack never reached anything


def _inconclusive(attempts: list[AttackStep]) -> bool:
    """Every attempt (at least two) got the same answer in under INSTANT_MS: a gateway, a crash page or a closed port
    answering, not the feature holding (2026-11-26)."""
    answered = [s for s in attempts if s.outcome in (Outcome.FAILED, Outcome.UNCONFIRMED)]
    if len(answered) < 2 or len(answered) != len([s for s in attempts if s.outcome is not Outcome.ERROR]):
        return False
    return all(s.ms is not None and s.ms < INSTANT_MS and s.response_sha for s in answered) and len({s.response_sha for s in answered}) == 1


def coverage_table(run: AttackRun) -> dict[str, Coverage]:
    """Every OWASP id (Web + LLM + Agentic) mapped to where it ended. Ids outside the known list are ignored. What the
    steps show always wins (shadow mode, 2026-11-26): the orchestrator's own call (set_coverage) applies only to an area
    with no attempt; where it disagrees with the steps it is kept beside them (`shadow`), never instead."""
    proven: set[str] = set()
    attempts: dict[str, list[AttackStep]] = {}
    for step in run.steps:
        if step.approval not in _ATTEMPTED or step.control_for is not None:
            continue  # a blocked/pending step is not an attempt; a control step is code's baseline, not an attack
        for cat in step.owasp:
            if cat not in owasp.ALL:
                continue
            if step.outcome is Outcome.SUCCEEDED:
                proven.add(cat)
            elif step.outcome in (Outcome.FAILED, Outcome.ERROR, Outcome.UNCONFIRMED):  # an unconfirmed claim is an attempt, never a proof
                attempts.setdefault(cat, []).append(step)
    table: dict[str, Coverage] = {}
    for cat in owasp.ALL:
        if cat in proven:
            table[cat] = Coverage.PROVEN
        elif cat in attempts:
            table[cat] = Coverage.INCONCLUSIVE if _inconclusive(attempts[cat]) else Coverage.ATTEMPTED
        elif cat in run.coverage:
            table[cat] = run.coverage[cat]
        else:
            table[cat] = Coverage.NOT_ATTEMPTED
    return table


def shadow(run: AttackRun) -> list[dict[str, str]]:
    """The orchestrator's coverage calls that the steps overrule: what it said, and what stands."""
    table = coverage_table(run)
    return [{"category": cat, "said": said.value, "stands": table[cat].value}
            for cat, said in sorted(run.coverage.items()) if cat in table and table[cat] is not said]  # fmt: skip


def counts(table: dict[str, Coverage]) -> dict[str, int]:
    """How many categories ended in each state, for the report's one-line summary."""
    out = {c.value: 0 for c in Coverage}
    for status in table.values():
        out[status.value] += 1
    return out
