"""Step 4: what the deterministic stages left unplaced, resolved by the coding agent's answers where the claim can be checked.

The ledger (gaps.py) says what was not placed. A dynamic call a check is blocked by becomes a
`resolve_call` item; the agent's answer is used only if code can verify it (the targets are known
repo functions, the quote is in the code). Everything else stays in the ledger.
"""

from dataclasses import dataclass, field

from vibesecure.l1.endpoints import EndpointDef
from vibesecure.l1.harness.agents import AgentContext
from vibesecure.l1.launch import LaunchPoint
from vibesecure.l1.resolve.callgraph import CodeGraph
from vibesecure.l1.resolvers.dispatch import DispatchResult, resolve_dispatch


@dataclass
class ResidueResult:
    dispatch: DispatchResult = field(default_factory=DispatchResult)
    call_sites: int = 0  # calls in the repo's code
    placed_before: int = 0  # resolved to repo code or a package before any model step
    placed_after: int = 0

    def summary(self) -> str:
        d = self.dispatch
        if not (d.from_answers or d.rejected):
            return "no answers from the coding agent applied"
        return f"dynamic calls resolved by the coding agent's answers: {d.from_answers}, {d.rejected} rejected by the checks"

    def placement(self) -> str:
        pct = lambda n: f"{100 * n / max(self.call_sites, 1):.0f}%"  # noqa: E731
        return f"calls placed {self.placed_before} -> {self.placed_after} of {self.call_sites} ({pct(self.placed_before)} -> {pct(self.placed_after)})"


def resolve_gaps(cg: CodeGraph | None, ctx: AgentContext, endpoints: list[EndpointDef], launch: list[LaunchPoint] | None = None) -> ResidueResult:
    """Run the resolvers over the code graph, adding what they can verify to it."""
    res = ResidueResult()
    if cg is None:
        return res
    res.call_sites = cg.stats.call_sites
    res.placed_before = res.placed_after = cg.stats.resolved_repo + cg.stats.resolved_external
    res.dispatch = resolve_dispatch(cg, ctx)
    res.placed_after = cg.stats.resolved_repo + cg.stats.resolved_external
    return res
