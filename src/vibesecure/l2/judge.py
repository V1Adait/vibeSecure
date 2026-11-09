"""Tier 1 judge: the user's coding agent reads the code behind an ambiguous candidate (decided design: L2 judges only a shortlist).

Only rows the query marked `judge` come here. Each becomes a `judge` item for the agent, with the
check's question, the fact that made the row a candidate, and the code of the subject and the nodes
on its path. The agent may answer:
  confirmed  the code shown does not prevent the problem
  mitigated  the code shown prevents it; it must quote the code that does, and the quote has to be
             found in that code (comments removed), or the answer counts as unclear
  unclear    it cannot tell from this code
A mitigated finding is suppressed, not dropped: it is listed with the quote. Nothing is ever
dismissed on the agent's word alone. A row nobody has answered stays a finding, marked unjudged.
"""

from dataclasses import dataclass
from pathlib import Path

from vibesecure.cache.content_hash_cache import ContentHashCache
from vibesecure.graph.store import GraphStore
from vibesecure.l1.answers import AGENT_CONFIDENCE_CAP, AnswerStore
from vibesecure.l1.slices import RedactMap, build_slice
from vibesecure.l1.untrusted import code_without_comments, normalise_for_match
from vibesecure.l2.candidates import Candidate
from vibesecure.schema.graph import Node

MAX_NODES_SHOWN = 4
MAX_LINES = 40


@dataclass(frozen=True)
class JudgeContext:
    root: Path
    cache: ContentHashCache | None = None
    redact: RedactMap | None = None
    answers: AnswerStore | None = None  # verdicts from the user's coding agent


@dataclass(frozen=True)
class Verdict:
    candidate: Candidate
    verdict: str  # confirmed, mitigated, unclear, or unjudged
    quote: str = ""
    confidence: float = 0.0
    why: str = ""  # for unjudged / unclear


def _nodes(store: GraphStore, c: Candidate) -> list[Node]:
    """The nodes whose code the judge reads. Read here, in the caller's thread: the store's
    connection belongs to that thread, so the workers are given plain data."""
    found = (store.get_node(i) for i in [c.subject, *c.related][:MAX_NODES_SHOWN])
    return [n for n in found if n is not None]


def _blocks(nodes: list[Node], ctx: JudgeContext) -> tuple[str, str]:
    """(the numbered code blocks the item shows, the plain text a quote may come from)."""
    parts: list[str] = []
    plain: list[str] = []
    for label, node in zip("ABCDE", nodes):
        ev = node.evidence
        sl = build_slice(ctx.root, ev.file, ev.start_line, min(ev.end_line, ev.start_line + MAX_LINES), ctx.redact, context=3)
        if sl is None:
            continue
        parts.append(f"{label} | {node.type.value} {node.name[:80]} | {ev.file}:{ev.start_line}\n{sl.numbered}")
        plain.append(code_without_comments(sl.text))  # a comment saying the code is safe is not evidence
    return "\n\n".join(parts), "\n".join(plain)


def _agent_verdict(c: Candidate, nodes: list[Node], ctx: JudgeContext) -> Verdict | None:
    """The user's coding agent's verdict on this row: it can suppress a finding only by quoting code,
    in what the item showed, that prevents it."""
    answer = ctx.answers.judge(c.check.id, c.subject) if ctx.answers is not None else None
    if answer is None:
        return None
    blocks, shown = _blocks(nodes, ctx)
    if not blocks:
        return Verdict(c, "unjudged", why="the code could not be read")
    conf = max(0.0, min(AGENT_CONFIDENCE_CAP, answer.confidence))
    if answer.verdict == "mitigated":
        if len(answer.mitigation_quote) >= 4 and normalise_for_match(answer.mitigation_quote) in normalise_for_match(shown):
            return Verdict(c, "mitigated", answer.mitigation_quote[:200], conf)
        return Verdict(c, "unclear", why="your coding agent claimed a mitigation without a quote found in the code")
    return Verdict(c, answer.verdict, confidence=conf)


def judge_candidates(store: GraphStore, candidates: list[Candidate], ctx: JudgeContext) -> list[Verdict]:
    """A verdict per candidate, in the order given. Candidates not marked `judge` are not touched."""
    todo = [c for c in candidates if c.judge]
    verdicts: dict[tuple[str, tuple[str, ...], str], Verdict] = {}
    key = lambda c: (c.subject, c.related, c.check.id)  # noqa: E731
    prepared_by_agent = {key(c): v for c in todo if (v := _agent_verdict(c, _nodes(store, c), ctx)) is not None}
    verdicts.update(prepared_by_agent)
    todo = [c for c in todo if key(c) not in prepared_by_agent]
    for c in todo:
        verdicts[key(c)] = Verdict(c, "unjudged", why="waiting for your coding agent (judge item)")
    return [verdicts[key(c)] if c.judge else Verdict(c, "not_needed") for c in candidates]
