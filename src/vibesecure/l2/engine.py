"""L2: run the catalogue over the graph. Query, prune, judge a shortlist, emit, store.

Everything is reported: how many candidates each check found, how many were cut, which the judge
suppressed (with its quote), and which checks did not run and why. A check that did not run is
never reported as "no findings".
"""

from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING

from vibesecure.cache.content_hash_cache import ContentHashCache
from vibesecure.graph.store import GraphStore
from vibesecure.l1.answers import AnswerStore
from vibesecure.l1.pending import PendingItem
from vibesecure.l1.slices import RedactMap
from vibesecure.l2.candidates import CandidateRun, run_query
from vibesecure.l2.catalogue_loader import CatalogueError, load_catalogue
from vibesecure.l2.claims import run_claims
from vibesecure.l2.cooccurrence import run_co_occurrence
from vibesecure.l2.facts import run_facts
from vibesecure.l2.privilege import run_privilege
from vibesecure.l2.emit import to_finding
from vibesecure.l2.judge import MAX_NODES_SHOWN, JudgeContext, Verdict, judge_candidates
from vibesecure.l2.pass_through import run_pass_through
from vibesecure.l2.prune import prune
from vibesecure.l2.taint import run_taint
from vibesecure.schema.catalogue import CheckSpec
from vibesecure.schema.finding import Finding

if TYPE_CHECKING:
    from vibesecure.l2.paths import PathLedger
    from vibesecure.l2.assumptions import AssumptionLedger
    from vibesecure.l2.prompt_rules import RuleLedger


# The engines other than `sql`, each: (store, repo root, playbook) -> candidates.
RUNNERS: dict[str, Callable[[GraphStore, Path, CheckSpec], CandidateRun]] = {
    "must_pass_through": run_pass_through, "taint": run_taint, "claim_vs_enforcement": run_claims, "co_occurrence": run_co_occurrence, "facts": run_facts, "privilege": run_privilege,
}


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
    unverified: int = 0  # routes the engine could not read well enough to judge
    not_run: str = ""  # why this check did not run
    coverage: str = ""  # what the engine looked at (for a claims check: prompts read, claims found, restrictions it did not match)


@dataclass
class L2Result:
    findings: list[Finding] = field(default_factory=list)
    suppressed: list[tuple[Finding, str]] = field(default_factory=list)  # (finding, the quote that showed it prevented)
    runs: list[CheckRun] = field(default_factory=list)
    pending: list[PendingItem] = field(default_factory=list)  # ambiguous findings nobody has read
    # Every row a check raised, by the node it is about: (check id, verdict). The path accounting reads it (l2/paths.py):
    # a path whose operation an agent's checked answer covers is reviewed.
    verdicts: dict[str, list[tuple[str, str]]] = field(default_factory=dict)
    paths: "PathLedger | None" = None  # every way in -> dangerous operation path and its state (l2/paths.py)
    rules: "RuleLedger | None" = None  # every rule a prompt states and what enforces it (l2/prompt_rules.py)
    assumptions: "AssumptionLedger | None" = None  # what each area assumes and whether that can be broken (l2/assumptions.py)

    @property
    def not_run(self) -> list[CheckRun]:
        return [r for r in self.runs if r.not_run]

    def summary(self) -> str:
        ran = [r for r in self.runs if not r.not_run]
        text = f"{len(ran)} of {len(self.runs)} checks ran, {len(self.findings)} finding(s)"
        if self.suppressed:
            text += f", {len(self.suppressed)} suppressed by the judge (with the code that prevents them)"
        unverified = sum(r.unverified for r in ran)
        if unverified:
            text += f", {unverified} route(s) could not be verified (their code could not be read)"
        skipped = sum(r.over_cap for r in ran)
        if skipped:
            text += f", {skipped} lower-ranked candidate(s) not shown (per-check cap)"
        return text


MAX_ROLE_ITEMS = 40
NOT_LABELLED = "needs labelled library calls (none was labelled: no knowledge pack covers the calls, and your coding agent has not answered the label_call items yet)"


def _judge_item(store: GraphStore, check_id: str, v: Verdict) -> PendingItem:
    """A `judge` item for the coding agent: the subject's code, plus what a judge needs to read it, which the item's code
    alone does not carry: the check's question, the fact that raised the row, and where the related code is (a guard,
    the nodes on the path)."""
    c = v.candidate
    node = store.get_node(c.subject)
    places = []
    for related_id in c.related[:MAX_NODES_SHOWN]:
        related = store.get_node(related_id)
        if related is not None:
            places.append(f"- {related.type.value} {related.name[:80]} at {related.evidence.file}:{related.evidence.start_line}")
    question = c.check.judge_question or "Does the code shown prevent the problem described?"
    detail = f"Question: {question}\nFact: {c.detail}" + ("\nAlso read:\n" + "\n".join(places) if places else "")
    return PendingItem("judge", f"judge:{check_id}:{c.subject}", c.subject, v.why or "nobody has read the code",
                       file=node.evidence.file if node else "", detail=detail)  # fmt: skip


def run_l2(
    store: GraphStore,
    root: Path,
    *,
    cache: ContentHashCache | None = None,
    redact: RedactMap | None = None,
    labelled: bool,
    checks_dir: Path | None = None,
    answers: AnswerStore | None = None,
    ask_roles: bool = False,
) -> L2Result:
    """`labelled`: the graph's library calls were labelled by someone: a reviewed knowledge pack or the
    user's coding agent (or there were no unlabelled calls to wait for). The checks
    read labelled calls (sinks, sources, identity checks); with none labelled they cannot say
    anything and report that they did not run, never "no findings"."""
    result = L2Result()
    ctx = JudgeContext(root=root, cache=cache, redact=redact, answers=answers)
    for spec in load_catalogue(checks_dir):
        run = CheckRun(spec.id, spec.title)
        result.runs.append(run)
        if not labelled:
            run.not_run = NOT_LABELLED
            continue
        try:
            queried = RUNNERS[spec.engine](store, root, spec) if spec.engine in RUNNERS else run_query(store, spec)
        except CatalogueError:
            raise
        except Exception as exc:  # an engine bug must not take the scan down, and must not read as "no findings"
            run.not_run = f"its {spec.engine} engine failed ({type(exc).__name__}: {str(exc)[:120]})"
            continue
        if queried.error:
            run.not_run = f"its query failed ({queried.error})"
            continue
        run.candidates = len(queried.candidates)
        run.unverified = queried.unverified
        run.coverage = queried.coverage
        for function, route, call in queried.blocked:
            callee, _, line = call.partition(" (line ")  # the id carries the callee's text, never the line
            item = PendingItem("resolve_call", f"resolve:{function}:{callee}", function, f"the call {call} could not be followed on the way from {route}",
                               file=function.split("::", 1)[0], line=int(line.rstrip(")")) if line.rstrip(")").isdigit() else 0)  # fmt: skip
            if all(p.id != item.id for p in result.pending):
                result.pending.append(item)
        for fn in sorted(queried.met) if ask_roles else ():  # D10 option B: a path met a function nobody has said is or is not a check
            node = store.get_node(fn)
            item = PendingItem("role", f"role:{fn}", fn, f"the {spec.id} check followed a path through this function and nobody has said whether it checks identity, permission or input", file=fn.split("::", 1)[0])
            if node is not None and node.attrs.get("role_candidate") and all(p.id != item.id for p in result.pending) and len([p for p in result.pending if p.kind == "role"]) < MAX_ROLE_ITEMS:
                result.pending.append(item)
        kept = prune(queried.candidates)
        run.duplicates, run.over_cap = kept.duplicates, kept.over_cap
        verdicts = judge_candidates(store, kept.kept, ctx)
        for v in verdicts:
            if v.verdict == "unjudged" and v.candidate.judge:
                result.pending.append(_judge_item(store, spec.id, v))
        run.judged = sum(1 for v in verdicts if v.verdict in ("confirmed", "mitigated", "unclear"))
        for v in verdicts:
            result.verdicts.setdefault(v.candidate.subject, []).append((spec.id, v.verdict))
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
