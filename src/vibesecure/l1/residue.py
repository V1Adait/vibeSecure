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
from vibesecure.l1.resolvers.dispatch import DispatchResult, resolve_dispatch

REACH_DEPTH = 8  # how far from a route handler a call still counts as "reachable from outside"


@dataclass
class ResidueResult:
    dispatch: DispatchResult = field(default_factory=DispatchResult)

    def summary(self) -> str:
        d = self.dispatch
        if not (d.asked or d.skipped):
            return "nothing sent to a model"
        text = f"dynamic calls: {d.resolved} resolved, {d.rejected} answer(s) rejected by the checks"
        return text + (f", {d.skipped} not asked (over the cap)" if d.skipped else "")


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
    res.dispatch = resolve_dispatch(cg, ctx, _reachable(cg, endpoints))
    return res
