"""Prune and rank candidates, the same way for every check.

A path query can return the same finding by several routes, and a noisy repo can return thousands
of rows. Rows are de-duplicated by what they are about, ranked by severity and then confidence, and
cut to a per-check cap; what is cut is counted, so the report never hides that it happened.
"""

from dataclasses import dataclass, field

from vibesecure.l2.candidates import Candidate
from vibesecure.schema.finding import SEVERITY_RANK

MAX_PER_CHECK = 200


@dataclass
class Pruned:
    kept: list[Candidate] = field(default_factory=list)
    duplicates: int = 0
    over_cap: int = 0


def prune(candidates: list[Candidate], cap: int = MAX_PER_CHECK) -> Pruned:
    out = Pruned()
    best: dict[tuple[str, tuple[str, ...]], Candidate] = {}
    for c in candidates:
        key = (c.subject, tuple(sorted(c.related)))
        have = best.get(key)
        if have is None:
            best[key] = c
        else:
            out.duplicates += 1
            if (SEVERITY_RANK[c.severity], c.confidence) > (SEVERITY_RANK[have.severity], have.confidence):
                best[key] = c
    ranked = sorted(best.values(), key=lambda c: (-SEVERITY_RANK[c.severity], -c.confidence, c.subject, c.related))
    out.kept, out.over_cap = ranked[:cap], max(0, len(ranked) - cap)
    return out
