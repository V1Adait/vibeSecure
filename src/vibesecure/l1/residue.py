"""Step 4: what the deterministic stages left unplaced, resolved by a model where the claim can be checked.

The ledger (gaps.py) says what was not placed. Each resolver here takes one kind of gap, shows a
model the code and a closed list of possible answers, and keeps only answers that code can verify
(the answer is in the list, the quote is in the code shown). Everything else stays in the ledger.
All model calls go through the budget; with no model, or no budget left, the gaps simply remain.
"""

from collections import deque
from dataclasses import dataclass, field

from vibesecure.l1.endpoints import EndpointDef
from vibesecure.l1.harness.agents import AgentContext
from vibesecure.l1.resolve.callgraph import CodeGraph
from vibesecure.l1.labels import LabelContext, LabelResult
from vibesecure.l1.resolvers.callsites import CallsiteResult, label_unexplained_calls
from vibesecure.l1.resolvers.dispatch import DispatchResult, resolve_dispatch

REACH_DEPTH = 8  # how far from a route handler a call still counts as "reachable from outside"


@dataclass
class ResidueResult:
    dispatch: DispatchResult = field(default_factory=DispatchResult)
    callsites: CallsiteResult = field(default_factory=CallsiteResult)
    call_sites: int = 0  # calls in the repo's code
    placed_before: int = 0  # resolved to repo code or a package before any model step
    placed_after: int = 0

    def summary(self) -> str:
        d, c = self.dispatch, self.callsites
        if not (d.asked or d.skipped or c.asked or c.skipped):
            return "nothing sent to a model"
        parts = [f"dynamic calls: {d.resolved} resolved, {d.rejected} rejected by the checks" + (f", {d.skipped} not asked (over the cap)" if d.skipped else ""),
                 f"calls with no known library: {c.labelled} labelled, {c.rejected} rejected" + (f", {c.skipped} not asked (over the cap)" if c.skipped else "")]  # fmt: skip
        return "; ".join(parts)

    def placement(self) -> str:
        pct = lambda n: f"{100 * n / max(self.call_sites, 1):.0f}%"  # noqa: E731
        return f"calls placed {self.placed_before} -> {self.placed_after} of {self.call_sites} ({pct(self.placed_before)} -> {pct(self.placed_after)})"


def _reachable(cg: CodeGraph, endpoints: list[EndpointDef]) -> set[str]:
    """Functions a route handler can reach through the call graph."""
    callees: dict[str, set[str]] = {}
    for e in cg.edges:
        callees.setdefault(e.caller, set()).add(e.callee)
    start = {ep.handler_id or f"{ep.file}::{ep.handler}" for ep in endpoints}
    seen, queue = set(start), deque((s, 0) for s in start)
    while queue:
        node, depth = queue.popleft()
        if depth < REACH_DEPTH:
            for nxt in callees.get(node, ()):
                if nxt not in seen:
                    seen.add(nxt)
                    queue.append((nxt, depth + 1))
    return seen


def resolve_gaps(cg: CodeGraph | None, ctx: AgentContext, endpoints: list[EndpointDef]) -> ResidueResult:
    """Run the resolvers over the code graph, adding what they can verify to it."""
    res = ResidueResult()
    if cg is None:
        return res
    res.call_sites = cg.stats.call_sites
    res.placed_before = res.placed_after = cg.stats.resolved_repo + cg.stats.resolved_external
    res.dispatch = resolve_dispatch(cg, ctx, _reachable(cg, endpoints))
    res.placed_after = cg.stats.resolved_repo + cg.stats.resolved_external
    return res


def label_gaps(res: ResidueResult, cg: CodeGraph | None, labels: LabelResult, ctx: LabelContext, endpoints: list[EndpointDef]) -> None:
    """The step that needs the label table: calls on values no package explains."""
    if cg is None:
        return
    res.callsites = label_unexplained_calls(cg, labels, ctx, _reachable(cg, endpoints))
    res.placed_after = cg.stats.resolved_repo + cg.stats.resolved_external
