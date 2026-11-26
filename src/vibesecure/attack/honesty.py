"""The red team's stall and honesty checks, by code (docs/decisions.md, 2026-11-26).

- **No repeats:** a request identical to one already sent (same method, URL, headers and body) is not sent again; the
  earlier result comes back with a note, and the person is not asked to approve it twice. Requests tagged LLM10 (unbounded
  consumption) or A07 (authentication) may repeat, since sending the same request many times is how a rate limit or a
  lockout is tested. Browser actions are not checked: a login flow opens the same page more than once.
- **Stall:** after STALL steps in a row that bring no new target, OWASP area or outcome, every tool result carries a
  no-progress note, and Results shows the longest stall.
- **Inconclusive:** in attack/coverage.py: an area whose every attempt got the same instant answer.
"""

from __future__ import annotations

from typing import Any
from urllib.parse import urlsplit

from vibesecure.schema.attack import ActionKind, AttackRun, AttackStep, Outcome

STALL = 8
REPEAT_OK = {"LLM10", "A07"}  # areas where the same request sent again is the attack
_ANSWERED = (Outcome.FAILED, Outcome.SUCCEEDED, Outcome.UNCONFIRMED)


def repeat_of(run: AttackRun, action: str, owasp: list[str] | None) -> AttackStep | None:
    """An earlier request with exactly this action text that got an answer, unless this one may repeat."""
    if REPEAT_OK & set(owasp or []):
        return None
    for s in run.steps:
        if s.kind is ActionKind.REQUEST and s.control_for is None and s.action == action and s.outcome in _ANSWERED:
            return s
    return None


def _key(s: AttackStep) -> tuple[str, frozenset[str], str]:
    return (urlsplit(s.target).path if s.target else "", frozenset(s.owasp), s.outcome.value)


def stalls(run: AttackRun) -> tuple[list[int], int]:
    """(the lengths of every finished stretch of steps that brought nothing new, the stretch still going at the end). New
    means a target path, an OWASP area or an outcome not seen before. Control steps are code's, not the red team's."""
    seen_targets: set[str] = set()
    seen_areas: set[str] = set()
    seen_outcomes: set[str] = set()
    done, current = [], 0
    for s in run.steps:
        if s.control_for is not None or s.outcome is Outcome.PENDING:
            continue
        target, areas, outcome = _key(s)
        new = bool(target and target not in seen_targets) or bool(areas - seen_areas) or outcome not in seen_outcomes
        seen_targets.add(target)
        seen_areas |= areas
        seen_outcomes.add(outcome)
        if new:
            if current:
                done.append(current)
            current = 0
        else:
            current += 1
    return done, current


def longest_stall(run: AttackRun) -> int:
    done, current = stalls(run)
    return max([*done, current, 0])


def stall_note(run: AttackRun) -> str | None:
    """The note every tool result carries while the run is stalled."""
    _, current = stalls(run)
    if current >= STALL:
        return (f"no progress in the last {current} steps: no new target, OWASP area or outcome. Change approach, move to "
                "another surface, or report what you have.")
    return None


def with_note(run: AttackRun, result: dict[str, Any]) -> dict[str, Any]:
    note = stall_note(run)
    return {**result, "stall": note} if note else result
