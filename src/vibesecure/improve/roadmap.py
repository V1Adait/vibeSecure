"""Posture's roadmap (docs/decisions.md, 2026-11-25): code puts every unprotected or unknown control in a fixed tier, the
person's Claude Code (Sonnet 5.5) orders the steps within each tier and may merge steps one change closes, and code checks
that answer. An invalid answer falls back to code's order, so a roadmap always exists.

Tiers: 1) unprotected and Ship blocks on it, 2) unprotected and Ship warns, 3) unknown, with what would settle it.
Code's order within a tier: the most evidence against first, then the catalogue's order.
"""

from __future__ import annotations

import re
from typing import Any

from pydantic import BaseModel, ConfigDict, ValidationError

from vibesecure.improve.checklist import BY_ID
from vibesecure.improve.controls import BY_CONTROL
from vibesecure.l2.verify import Repo as QuoteRepo
from vibesecure.report.fix_prompt import INSTRUCTIONS
from vibesecure.schema.posture import (
    ControlResult,
    ControlState,
    Effect,
    Roadmap,
    RoadmapStep,
    Scorecard,
    Source,
)
from vibesecure.schema.ship import How, PhaseState, Quote

MAX_NOTE = 600  # characters


def tier_of(r: ControlResult) -> int | None:
    if r.state is ControlState.UNPROTECTED:
        return 1 if BY_CONTROL[r.control].blocks else 2
    if r.state is ControlState.UNKNOWN:
        return 3
    return None


def code_order(card: Scorecard) -> list[ControlResult]:
    """The roadmap's controls in code's order: by tier, then most evidence against, then catalogue order."""
    steps = [r for r in card.controls if tier_of(r) is not None]
    against = lambda r: sum(e.effect is Effect.AGAINST for e in r.evidence)  # noqa: E731
    return sorted(steps, key=lambda r: (tier_of(r), -against(r), r.control))


def settle_by(r: ControlResult, card: Scorecard) -> list[str]:
    """For an unknown control: what would give it evidence, from the phases it rests on that did not run or are stale."""
    links, state = BY_CONTROL[r.control].links, {s.source: s.state for s in card.sources}
    out = []

    def missing(source: Source, what: str) -> None:
        s = state.get(source, PhaseState.NOT_RUN)
        if s is not PhaseState.CURRENT:
            out.append(f"{what}" + (" again: it ran on older code" if s is PhaseState.OUT_OF_DATE else ""))

    if links.ship:
        needs = {h for i in links.ship for h in BY_ID[i].how}
        if needs <= {How.URL, How.SUPABASE}:
            out.append("run Ship with the deployed URL" if How.URL in needs else "run Ship with the Supabase URL and anon key")
        elif How.URL in needs:
            out.append("run Ship with the deployed URL to check the live site")
    if links.review or links.promise or links.cwe:
        missing(Source.REVIEW, "run the security review")
    if links.red_team:
        missing(Source.RED_TEAM, "run the red team")
    if links.evaluate:
        missing(Source.EVALUATE, "run Evaluate")
    return out or ["no phase settled it: check it by hand"]


def _fence(body: str) -> str:
    fence = "`" * max(3, 1 + max((len(m) for m in re.findall(r"`+", body)), default=0))
    return f"{fence}text\n{body}\n{fence}"


def fix_prompt(results: list[ControlResult]) -> str:
    """The text the person copies into their coding agent for one step: our fixed instructions, then what is missing,
    each piece of evidence fenced as data. Empty for a step with no evidence against it."""
    blocks: list[str] = []
    for r in results:
        for e in r.evidence:
            if e.effect is not Effect.AGAINST:
                continue
            lines = [f"control: {r.control} {BY_CONTROL[r.control].title}", f"evidence ({e.source.value}): {e.text[:1500]}"]
            if e.file:
                lines.append(f"where: {e.file}")
            for q in e.quotes[:3]:
                lines += [f"code ({q.file}):", q.quote[:2000]]
            blocks.append(f"Finding {len(blocks) + 1}\n{_fence(chr(10).join(lines))}")
    if not blocks:
        return ""
    titles = "; ".join(BY_CONTROL[r.control].title for r in results)
    return f"{INSTRUCTIONS}\nThe control to add: {titles}.\n\nFindings ({len(blocks)}):\n\n" + "\n\n".join(blocks) + "\n"


def _step(results: list[ControlResult], card: Scorecard, note: str | None = None, quotes: list[Quote] | None = None) -> RoadmapStep:
    tier = tier_of(results[0])
    assert tier is not None
    return RoadmapStep(controls=[r.control for r in results], tier=tier, note=note, quotes=quotes or [],
                       settle_by=settle_by(results[0], card) if tier == 3 else [], fix_prompt=fix_prompt(results))  # fmt: skip


def by_code(card: Scorecard, dropped: list[dict[str, str]] | None = None) -> Roadmap:
    return Roadmap(steps=[_step([r], card) for r in code_order(card)], ordered_by="code", dropped=dropped or [])


def context(card: Scorecard) -> list[dict[str, Any]]:
    """What the agent is told about the roadmap's controls, built by code, in code's order."""
    out = []
    for r in code_order(card):
        out.append({"control": r.control, "title": BY_CONTROL[r.control].title, "tier": tier_of(r),
                    "evidence": [{"source": e.source.value, "effect": e.effect.value, "text": e.text[:500],
                                  "file": e.file, "quotes": [q.model_dump() for q in e.quotes[:3]]} for e in r.evidence]})  # fmt: skip
    return out


# --- the agent's answer -------------------------------------------------------------------------------------------


class _Loose(BaseModel):
    model_config = ConfigDict(extra="ignore")


class _Quote(_Loose):
    file: str
    quote: str


class _Step(_Loose):
    controls: list[str]
    note: str = ""
    quotes: list[_Quote] = []


def _files(r: ControlResult) -> set[str]:
    return {f for e in r.evidence for f in [e.file, *(q.file for q in e.quotes)] if f}


def check(raw: Any, card: Scorecard, repo: QuoteRepo) -> Roadmap:
    """The agent's roadmap as code checks it. The whole answer falls back to code's order when a control is missing,
    repeated or unknown, or a step leaves its tier or comes before a lower tier; a note whose quote is not in its file
    is dropped; a merge whose controls share no quoted file is split back into single steps."""
    by = {r.control: r for r in code_order(card)}
    dropped: list[dict[str, str]] = []
    try:
        steps = [_Step.model_validate(s) for s in raw] if isinstance(raw, list) else None
    except ValidationError:
        steps = None
    if steps is None:
        return by_code(card, [{"part": "roadmap", "reason": "not a valid roadmap: code's order is used"}])
    seen = [c for s in steps for c in s.controls]
    if sorted(seen) != sorted(by) or len(set(seen)) != len(seen):
        return by_code(card, [{"part": "roadmap", "reason": "a control is missing, repeated or not on the roadmap: code's order is used"}])
    tiers = [{tier_of(by[c]) or 0 for c in s.controls} for s in steps]  # every control here has a tier (code_order)
    if any(len(t) != 1 for t in tiers) or [min(t) for t in tiers] != sorted(min(t) for t in tiers):
        return by_code(card, [{"part": "roadmap", "reason": "a step left its tier: code's order is used"}])

    out = []
    for s in steps:
        results = [by[c] for c in s.controls]
        quotes: list[Quote] = []
        why = None
        for q in s.quotes[:5]:
            rel = repo.rel(q.file)
            if rel is None or repo.find(rel, q.quote, 0) is None:
                why = f"the quote is not in {q.file}"
                break
            quotes.append(Quote(file=rel, quote=q.quote.strip()[:2000]))
        note = s.note.strip()[:MAX_NOTE] or None
        if why:
            dropped.append({"part": f"note on {', '.join(s.controls)}", "reason": why})
            note, quotes = None, []
        elif note and not quotes:
            dropped.append({"part": f"note on {', '.join(s.controls)}", "reason": "a note needs a quote of the code"})
            note = None
        if len(results) > 1:
            shared = set.intersection(*(_files(r) for r in results)) & {q.file for q in quotes}
            if not shared:
                dropped.append({"part": f"merge of {', '.join(s.controls)}", "reason": "the merged controls share no quoted file"})
                out += [_step([r], card) for r in results]
                continue
        out.append(_step(results, card, note, quotes))
    return Roadmap(steps=out, ordered_by="agent", dropped=dropped)
