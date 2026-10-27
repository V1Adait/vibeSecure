"""L2: run the catalogue over the graph. Query, prune, judge a shortlist, emit, store.

Everything is reported: how many candidates each check found, how many were cut, which the judge
suppressed (with its quote), and which checks did not run and why. A check that did not run is
never reported as "no findings".
"""

from dataclasses import dataclass, field
from pathlib import Path

from vibesecure.cache.content_hash_cache import ContentHashCache
from vibesecure.graph.store import GraphStore
from vibesecure.l1.slices import RedactMap
from vibesecure.l2.candidates import run_query
from vibesecure.l2.catalogue_loader import load_catalogue
from vibesecure.l2.emit import to_finding
from vibesecure.l2.judge import JudgeContext, judge_candidates
from vibesecure.l2.prune import prune
from vibesecure.model.adapter import ModelAdapter
from vibesecure.model.budget import Budget
from vibesecure.schema.finding import Finding


@dataclass
class CheckRun:
    check_id: str
    title: str
    candidates: int = 0
    duplicates: int = 0
    over_cap: int = 0
    judged: int = 0
    findings: int = 0
    suppressed: int = 0
    unlocatable: int = 0
    not_run: str = ""  # why this check did not run


@dataclass
class L2Result:
    findings: list[Finding] = field(default_factory=list)
    suppressed: list[tuple[Finding, str]] = field(default_factory=list)  # (finding, the quote that showed it prevented)
    runs: list[CheckRun] = field(default_factory=list)

    @property
    def not_run(self) -> list[CheckRun]:
        return [r for r in self.runs if r.not_run]

    def summary(self) -> str:
        ran = [r for r in self.runs if not r.not_run]
        text = f"{len(ran)} of {len(self.runs)} checks ran, {len(self.findings)} finding(s)"
        if self.suppressed:
            text += f", {len(self.suppressed)} suppressed by the judge (with the code that prevents them)"
        skipped = sum(r.over_cap for r in ran)
        if skipped:
            text += f", {skipped} lower-ranked candidate(s) not shown (per-check cap)"
        return text


def run_l2(
    store: GraphStore,
    root: Path,
    *,
    adapter: ModelAdapter | None,
    budget: Budget,
    model: str,
    cache: ContentHashCache | None = None,
    redact: RedactMap | None = None,
    model_ran: bool,
    checks_dir: Path | None = None,
) -> L2Result:
    """`model_ran`: the graph was labelled by a model. The checks read labelled calls (sinks, sources,
    identity checks), so without that they cannot say anything and report that they did not run."""
    result = L2Result()
    ctx = JudgeContext(root=root, adapter=adapter, budget=budget, model=model, cache=cache, redact=redact)
    for spec in load_catalogue(checks_dir):
        run = CheckRun(spec.id, spec.title)
        result.runs.append(run)
        if not model_ran:
            run.not_run = "needs the model-labelled calls (no API key, so nothing was labelled)"
            continue
        queried = run_query(store, spec)
        if queried.error:
            run.not_run = f"its query failed ({queried.error})"
            continue
        run.candidates = len(queried.candidates)
        kept = prune(queried.candidates)
        run.duplicates, run.over_cap = kept.duplicates, kept.over_cap
        verdicts = judge_candidates(store, kept.kept, ctx)
        run.judged = sum(1 for v in verdicts if v.verdict in ("confirmed", "mitigated", "unclear"))
        with store.batch():
            for v in verdicts:
                finding = to_finding(store, v)
                if finding is None:
                    run.unlocatable += 1
                    continue
                if v.verdict == "mitigated":
                    run.suppressed += 1
                    result.suppressed.append((finding, v.quote))
                    continue
                store.upsert_finding(finding)
                store.attach_finding(v.candidate.subject, finding.id)
                result.findings.append(finding)
                run.findings += 1
    return result
