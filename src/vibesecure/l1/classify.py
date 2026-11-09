"""Stage B of L1: what capability does each package give this application?

The user's coding agent answers a `classify_package` item for each package the repo uses: one claim
per capability, each backed by a quote from the code that uses the package. Code checks each quote
against those use sites, so a claim the code does not show is dropped; the package's registry text
can never back a capability (it is shown as hints only). An answer is about the package, so it is
kept in the shared answer cache by package version and reused by later scans of any repo, checked
again against each repo's code. A package nobody has answered for stays unclassified.
"""

import re
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path
from typing import Literal

from vibesecure.cache.content_hash_cache import ContentHashCache
from vibesecure.l1.answers import AGENT_CONFIDENCE_CAP, AnswerStore, ClassifyAnswer
from vibesecure.l1.capabilities import DEFINITIONS, Capability
from vibesecure.l1.installed import InstalledPackage
from vibesecure.l1.inventory import Inventory, PackageRecord, PackageState
from vibesecure.l1.registry import Fetch, lookup
from vibesecure.l1.slices import RedactMap, use_site_slice
from vibesecure.l1.untrusted import normalise_for_match
from vibesecure.l1.usage import UseSite
from vibesecure.schema.evidence import Frozen

MAX_SITES = 8
_PROPOSED = re.compile(r"^[a-z][a-z0-9_]{2,39}$")
_USE_ORDER = {"call": 0, "subclass": 1, "decorator": 2, "assign": 3, "argument": 4, "attribute": 5, "reference": 6}
_METADATA_FIELDS = ("summary", "keywords", "classifiers", "requires", "description")

# ----------------------------------------------------------------- claims as checked by `verify`


class EvidenceOut(Frozen):
    source: Literal["metadata", "use_site"]
    ref: str  # a metadata field name, or a use-site id such as "U2"
    quote: str  # copied exactly from that source


class ClaimOut(Frozen):
    tag: Capability
    proposed_tag: str  # snake_case name when tag is "other", otherwise an empty string
    why: str
    evidence: list[EvidenceOut]


class ClassificationOut(Frozen):
    package_summary: str
    capabilities: list[ClaimOut]
    confidence: float


# ------------------------------------------------------------------------------- result shape


class VerifiedEvidence(Frozen):
    source: Literal["metadata", "use_site"]
    ref: str
    quote: str
    file: str | None = None
    line: int | None = None


class ClassifiedCapability(Frozen):
    tag: Capability
    proposed_tag: str | None = None
    why: str
    evidence: list[VerifiedEvidence]
    code_backed: bool
    views: list[str]  # which views produced it: "with_metadata", "code_only"
    conflicting: bool = False  # the two views disagreed about this capability


Status = Literal["classified", "conflicting", "unclassified", "unresolved", "not_applicable"]


class ClassifiedPackage(Frozen):
    key: str
    state: PackageState
    status: Status
    capabilities: list[ClassifiedCapability] = []
    metadata_only: list[str] = []  # tags the registry text claimed that the code does not show
    rejected: int = 0  # claims dropped for having no verifiable evidence
    summary: str = ""
    confidence: float = 0.0
    reason: str | None = None  # why it is unclassified/unresolved/not applicable
    model: str | None = None  # "agent" when the coding agent's answer classified it
    metadata_source: str = "none"
    hints: list[str] = []


# ------------------------------------------------------------------------------- building input


def pick_use_sites(uses: list[UseSite], limit: int = MAX_SITES) -> list[UseSite]:
    seen: set[tuple[str, str, str, str | None]] = set()
    ordered = sorted(uses, key=lambda u: (_USE_ORDER.get(u.kind, 9), u.via != "direct", u.file, u.start_byte))
    picked: list[UseSite] = []
    for use in ordered:
        if use.kind == "annotation":
            continue
        key = (use.file, use.symbol, use.kind, use.chain)
        if key in seen:
            continue
        seen.add(key)
        picked.append(use)
        if len(picked) == limit:
            break
    return picked


def _quote_in(quote: str, source: str) -> bool:
    needle = normalise_for_match(quote)
    return len(needle) >= 4 and needle in normalise_for_match(source)


def verify(
    out: ClassificationOut,
    fields: dict[str, str],
    sites: dict[str, tuple[UseSite, str]],
    has_sites: bool,
    view: str,
) -> tuple[list[ClassifiedCapability], list[str], int]:
    """(kept capabilities, tags claimed only by metadata, claims rejected outright)."""
    kept: list[ClassifiedCapability] = []
    metadata_only: list[str] = []
    rejected = 0
    for claim in out.capabilities:
        proposed = claim.proposed_tag.strip() or None
        if claim.tag == Capability.OTHER and (proposed is None or not _PROPOSED.match(proposed)):
            rejected += 1
            continue
        if claim.tag != Capability.OTHER:
            proposed = None
        good: list[VerifiedEvidence] = []
        for ev in claim.evidence:
            if ev.source == "metadata":
                text = fields.get(ev.ref)
                if text and _quote_in(ev.quote, text):
                    good.append(VerifiedEvidence(source="metadata", ref=ev.ref, quote=ev.quote))
            elif ev.ref in sites and _quote_in(ev.quote, sites[ev.ref][1]):
                use = sites[ev.ref][0]
                good.append(
                    VerifiedEvidence(source="use_site", ref=ev.ref, quote=ev.quote, file=use.file, line=use.start_line)
                )
        if not good:
            rejected += 1
            continue
        code_backed = any(e.source == "use_site" for e in good)
        if has_sites and not code_backed:
            # The registry text says so, the repository's code does not: it does not count.
            metadata_only.append(claim.tag.value if proposed is None else f"other:{proposed}")
            continue
        kept.append(
            ClassifiedCapability(
                tag=claim.tag, proposed_tag=proposed, why=claim.why[:300], evidence=good,
                code_backed=code_backed, views=[view],
            )  # fmt: skip
        )
    return kept, metadata_only, rejected


# --------------------------------------------------------------------------------- orchestration


@dataclass(frozen=True)
class ClassifyContext:
    root: Path
    cache: ContentHashCache | None = None
    fetch: Fetch | None = None
    redact: RedactMap = field(default_factory=dict)
    workers: int = 8
    answers: AnswerStore | None = None  # the user's coding agent's answers to earlier pending items


def _selected(pkg: PackageRecord) -> tuple[bool, str]:
    if pkg.state in (PackageState.USED, PackageState.IMPORTED_FOR_EFFECT):
        return True, ""
    if pkg.state == PackageState.DECLARED_ONLY and pkg.possibly_dynamic:
        return True, ""
    reasons = {
        PackageState.DECLARED_ONLY: "declared but never imported",
        PackageState.IMPORTED_UNUSED: "imported but never used",
        PackageState.TYPE_ONLY: "used only in type annotations",
    }
    return False, reasons.get(pkg.state, "not used")


def _classify_from_agent(pkg: PackageRecord, uses: list[UseSite], answer: ClassifyAnswer, metadata_source: str, hints: list[str], ctx: ClassifyContext) -> ClassifiedPackage | None:
    """The user's coding agent's classification: a capability counts only
    when its quote is found in the code that uses the package (registry text cannot back it).
    Nothing verified means the answer is not used and the package stays as it was."""
    sites: dict[str, tuple[UseSite, str]] = {}
    for use in pick_use_sites(uses):
        sl = use_site_slice(ctx.root, use, ctx.redact)
        if sl is not None:
            sites[f"U{len(sites) + 1}"] = (use, sl.text)
    claims = []
    for claim in answer.capabilities:
        ref = next((sid for sid, (_, text) in sites.items() if _quote_in(claim.quote, text)), "")
        claims.append(ClaimOut(tag=claim.tag, proposed_tag=claim.proposed_tag, why=claim.why, evidence=[EvidenceOut(source="use_site", ref=ref, quote=claim.quote)]))
    kept, _, rejected = verify(ClassificationOut(package_summary=answer.summary, capabilities=claims, confidence=answer.confidence), {}, sites, bool(sites), "agent")
    if not kept and answer.capabilities:
        return None
    return ClassifiedPackage(
        key=pkg.key, state=pkg.state, status="classified", capabilities=kept, rejected=rejected, summary=answer.summary[:300],
        confidence=round(max(0.0, min(AGENT_CONFIDENCE_CAP, answer.confidence)), 2), model="agent", metadata_source=metadata_source, hints=hints,
    )  # fmt: skip


def _classify_one(
    pkg: PackageRecord,
    uses: list[UseSite],
    installed: InstalledPackage | None,
    ctx: ClassifyContext,
) -> ClassifiedPackage:
    ok, why_not = _selected(pkg)
    if not ok:
        return ClassifiedPackage(key=pkg.key, state=pkg.state, status="not_applicable", reason=why_not)
    version = pkg.versions[0] if pkg.versions else None
    meta = lookup(pkg.ecosystem, pkg.name, version, installed, ctx.fetch, ctx.cache)
    hints = [c for c in meta.classifiers if "artificial intelligence" in c.lower()][:3]
    answer = ctx.answers.classification(pkg.key, pkg.versions[-1] if pkg.versions else "") if ctx.answers is not None else None
    if answer is not None:
        agent = _classify_from_agent(pkg, uses, answer, meta.source, hints, ctx)
        if agent is not None:
            return agent
        why = "your coding agent's answer had no claim backed by the code that uses the package"
    else:
        why = "waiting for your coding agent (classify_package item)"
    return ClassifiedPackage(key=pkg.key, state=pkg.state, status="unclassified", reason=why, metadata_source=meta.source, hints=hints)


def uses_by_package(inventory: Inventory) -> dict[str, list[UseSite]]:
    out: dict[str, list[UseSite]] = defaultdict(list)
    index = {(r.imp.file, r.index): f"{r.ecosystem}:{r.package}" for r in inventory.imports if r.package and r.ecosystem}
    for use in inventory.uses:
        key = index.get((use.file, use.binding))
        if key:
            out[key].append(use)
    return out


def classify_inventory(
    inventory: Inventory,
    installed: list[InstalledPackage],
    ctx: ClassifyContext,
) -> list[ClassifiedPackage]:
    uses_by_key = uses_by_package(inventory)
    installed_by_key = {f"{i.ecosystem}:{i.name}": i for i in installed}

    def work(pkg: PackageRecord) -> ClassifiedPackage:
        return _classify_one(pkg, uses_by_key.get(pkg.key, []), installed_by_key.get(pkg.key), ctx)

    with ThreadPoolExecutor(max_workers=ctx.workers) as pool:
        return list(pool.map(work, inventory.packages))


def mapping_coverage(classified: list[ClassifiedPackage]) -> tuple[int, int]:
    """(packages with a usable classification, packages that needed one)."""
    needed = [c for c in classified if c.status != "not_applicable"]
    done = [c for c in needed if c.status in ("classified", "conflicting")]
    return len(done), len(needed)
