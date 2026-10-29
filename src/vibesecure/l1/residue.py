"""Step 4: what the deterministic stages left unplaced, resolved by a model where the claim can be checked.

The ledger (gaps.py) says what was not placed. Each resolver here takes one kind of gap, shows a
model the code and a closed list of possible answers, and keeps only answers that code can verify
(the answer is in the list, the quote is in the code shown). Everything else stays in the ledger.
All model calls go through the budget; with no model, or no budget left, the gaps simply remain.
"""

from dataclasses import dataclass, field

from vibesecure.l1.endpoints import EndpointDef
from vibesecure.l1.harness.agents import AgentContext
from vibesecure.l1.launch import LaunchPoint
from vibesecure.l1.resolve.callgraph import CodeGraph
from vibesecure.l1.labels import LabelContext, LabelResult
from vibesecure.l1.resolvers.callsites import CallsiteResult, label_unexplained_calls
from vibesecure.l1.resolvers.dispatch import DispatchResult, resolve_dispatch
from vibesecure.l1.resolvers.onpath import OnPath, find_on_path


@dataclass
class ResidueResult:
    dispatch: DispatchResult = field(default_factory=DispatchResult)
    callsites: CallsiteResult = field(default_factory=CallsiteResult)
    on_path: OnPath = field(default_factory=lambda: OnPath(None, 0))
    call_sites: int = 0  # calls in the repo's code
    placed_before: int = 0  # resolved to repo code or a package before any model step
    placed_after: int = 0

    def summary(self) -> str:
        d, c = self.dispatch, self.callsites
        if not (d.asked or d.skipped or d.off_path or c.asked or c.skipped or c.off_path):
            return "nothing sent to a model"
        parts = [f"dynamic calls: {d.resolved} resolved, {d.rejected} rejected by the checks" + self._not_asked(d.skipped, d.off_path),
                 f"calls with no known library: {c.labelled} labelled, {c.rejected} rejected" + self._not_asked(c.skipped, c.off_path)]  # fmt: skip
        return "; ".join(parts)

    @staticmethod
    def _not_asked(over_cap: int, off_path: int) -> str:
        why = [f"{n} {reason}" for n, reason in ((off_path, "in code no entry point reaches"), (over_cap, "over the cap")) if n]
        return f", not asked: {', '.join(why)}" if why else ""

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
    res.on_path = find_on_path(cg, endpoints, launch)
    res.dispatch = resolve_dispatch(cg, ctx, res.on_path)
    res.placed_after = cg.stats.resolved_repo + cg.stats.resolved_external
    return res


def label_gaps(res: ResidueResult, cg: CodeGraph | None, labels: LabelResult, ctx: LabelContext, endpoints: list[EndpointDef]) -> None:
    """The step that needs the label table: calls on values no package explains."""
    if cg is None:
        return
    res.callsites = label_unexplained_calls(cg, labels, ctx, res.on_path)
    res.placed_after = cg.stats.resolved_repo + cg.stats.resolved_external
