from __future__ import annotations

from typing import Any

from vibesecure.improve.controls import BY_CONTROL
from vibesecure.schema.posture import Effect, Scorecard, Source

_FINDINGS = (Source.SCAN, Source.REVIEW)


def findings(card: Scorecard) -> dict[str, str]:
    """Stable finding id -> its text, for every finding that is evidence against a control."""
    out: dict[str, str] = {}
    for r in card.controls:
        for e in r.evidence:
            if e.source in _FINDINGS and e.effect is Effect.AGAINST and e.ref != "promises":
                out.setdefault(e.ref, e.text + (f" ({e.file})" if e.file else ""))
    return out


def compare(card: Scorecard, before: Scorecard | None) -> dict[str, Any] | None:
    """What changed since `before`, or None when there is no previous run."""
    if before is None:
        return None
    was = {r.control: r.state for r in before.controls}
    changes = [{"control": r.control, "title": BY_CONTROL[r.control].title, "before": was[r.control].value, "after": r.state.value}
               for r in card.controls if r.control in was and r.control in BY_CONTROL and was[r.control] is not r.state]
    now, then = findings(card), findings(before)
    return {"controls": changes,
            "new_findings": [{"id": k, "text": v} for k, v in sorted(now.items()) if k not in then],
            "gone_findings": [{"id": k, "text": v} for k, v in sorted(then.items()) if k not in now]}
