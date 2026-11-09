"""Calls through a value chosen at run time (`TOOLS[name](args)`, a registry, a callback): which repo function runs?

The resolver already follows values it can see. What is left are calls where nothing in the code
says which function arrives, often because a registry is built by decorators or by name. A check
that is blocked by one lists it as a `resolve_call` item; the user's coding agent picks from the
candidate functions shown with it. Code checks every answer: each target must be a repo function the
scan knows, and the quote must be in the call's code or a target's first line; anything else is
dropped and the call stays in the ledger as unresolved. Added edges carry a capped confidence.
"""

from collections import defaultdict
from dataclasses import dataclass
from pathlib import PurePosixPath

from vibesecure.l1.answers import AGENT_CONFIDENCE_CAP
from vibesecure.l1.gaps import is_dynamic
from vibesecure.l1.harness.agents import AgentContext
from vibesecure.l1.resolve.callgraph import CallEdge, CodeGraph, Unresolved
from vibesecure.l1.resolve.structure import Definition
from vibesecure.l1.slices import build_slice
from vibesecure.l1.untrusted import code_without_comments, normalise_for_match
from vibesecure.schema.evidence import Frozen

MAX_PICKS = 3


@dataclass
class DispatchResult:
    resolved: int = 0
    rejected: int = 0  # answers dropped by the checks
    from_answers: int = 0  # calls resolved from the coding agent's stored answers


def _link(cg: CodeGraph, added: list[tuple[Unresolved, list[str], float, str]], res: DispatchResult) -> None:
    """Add resolved calls to the call graph. `source` ("model" or "agent") is kept on each edge."""
    assert cg.flow is not None
    overlay: dict[tuple[str, int], list[str]] = {}
    for u, target_ids, conf, source in added:
        site = u.site
        for did in target_ids:
            cg.edges.append(CallEdge(site.caller, did, "dynamic", source, conf, site.file, site.start_line, site.end_line, site.start_byte, site.end_byte))
            cg.flow.incoming.setdefault(did, []).append((site, False))
        cg.site_targets[site.key] = target_ids
        overlay[(site.file, site.end_byte)] = target_ids
        cg.stats.edges_by_kind["dynamic"] += len(target_ids)
        cg.stats.resolved_repo += 1
        cg.stats.unresolved[u.reason] -= 1
        res.resolved += 1
    if overlay:
        base = cg.flow.call_targets
        cg.flow.call_targets = lambda file, end: [*base(file, end), *overlay.get((file, end), [])]
        done = {id(u) for u, _, _, _ in added}
        cg.unresolved[:] = [u for u in cg.unresolved if id(u) not in done]


def apply_answers(cg: CodeGraph, ctx: AgentContext, res: DispatchResult) -> None:
    """Resolve the calls that stored answers cover. An answer is used only if every target is a repo
    function the scan knows and its quote is in the call's code or a target's first line, comments
    removed. Anything else is left unresolved."""
    if ctx.answers is None or not len(ctx.answers) or cg.flow is None:
        return
    added: list[tuple[Unresolved, list[str], float, str]] = []
    for u in cg.unresolved:
        site = u.site
        ans = ctx.answers.resolution(site.caller, site.callee.text[:60])
        if ans is None or not ans.targets:
            continue
        found = [cg.definitions.get(t) for t in ans.targets[:MAX_PICKS]]
        targets = [d for d in found if d is not None and d.kind == "function"]
        sl = build_slice(ctx.root, site.file, site.start_line, site.end_line, ctx.redact, context=6)
        if sl is None or len(targets) < len(found):
            continue
        shown = code_without_comments(sl.text)
        for d in targets:
            first = build_slice(ctx.root, d.file, d.start_line, d.start_line, ctx.redact, context=0)
            shown += "\n" + (first.text.strip() if first is not None else "")
        if len(ans.evidence_quote) < 4 or normalise_for_match(ans.evidence_quote) not in normalise_for_match(shown):
            res.rejected += 1
            continue
        added.append((u, [d.id for d in targets], max(0.0, min(AGENT_CONFIDENCE_CAP, ans.confidence)), ans.by))
    _link(cg, added, res)
    res.from_answers += len(added)


def resolve_dispatch(cg: CodeGraph, ctx: AgentContext) -> DispatchResult:
    """Add the calls the coding agent's stored answers resolve, after the checks above, to the call graph."""
    res = DispatchResult()
    if cg.flow is not None:
        apply_answers(cg, ctx, res)
    return res
