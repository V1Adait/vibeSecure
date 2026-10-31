"""Rank, read and refute. Every model call goes through the model adapter (run_structured): strict schema, retry once, budget reserved first.

Every claim carries the verbatim quote the reader gave; code checks the quote is in the slice. A claim whose quote is not
in the code is never reported. Claims with no refuter verdict (budget ran out) are counted as `unrefuted`, never reported.
"""

from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from typing import Any

from vibesecure.cache.content_hash_cache import ContentHashCache
from vibesecure.core import prompts as P
from vibesecure.core.origins import CallerGate
from vibesecure.core.select import CoreSlice, code_only, priority
from vibesecure.core.trust import GateDecision, gate, norm
from vibesecure.model.adapter import ModelAdapter
from vibesecure.model.budget import Budget
from vibesecure.model.structured import run_structured

WORKERS = 6


@dataclass
class Claim:
    slice_id: str
    file: str
    name: str
    exploit: str
    quote: str
    severity: str
    confidence: float
    source_kind: str
    source_quote: str
    quote_verified: bool
    gate: GateDecision | None = None
    verdict: str = ""  # holds | unclear | refuted | "" (no verdict)
    verdict_reason: str = ""

    def as_dict(self) -> dict[str, Any]:
        return {
            "slice": self.slice_id, "file": self.file, "function": self.name, "exploit": self.exploit, "quote": self.quote,
            "severity": self.severity, "confidence": self.confidence, "quote_verified": self.quote_verified,
            "source": {"kind": self.source_kind, "quote": self.source_quote},
            "trust_gate": None if self.gate is None else {"kept": self.gate.keep, "reason": self.gate.reason, "map": self.gate.map_check},
            "verdict": self.verdict, "verdict_reason": self.verdict_reason,
        }


@dataclass
class ReadResult:
    ranked: int = 0
    read: int = 0
    claims: list[Claim] = field(default_factory=list)
    unresolved: int = 0  # slices or claims whose model call could not be completed (budget, invalid output)

    def count(self, pred: Any) -> int:
        return sum(1 for c in self.claims if pred(c))


def rank_slices(slices: list[CoreSlice], adapter: ModelAdapter, budget: Budget, model: str, cache: ContentHashCache | None) -> int:
    """Cheap 0-3 score per slice. A slice that reaches danger is never ranked below 1; one with a labelled risky operation is read closely."""
    unresolved = 0

    def one(s: CoreSlice) -> int:
        out = run_structured(adapter, budget, kind="core-rank", model=model, prefix=P.RANK_SYSTEM, content=P.rank_message(s.file, s.name, s.code[:2500]),
                             output=P.RankOut, max_output_tokens=120, describe=f"rank {s.id}", cache=cache)
        return out.value.score if out.value is not None else -1

    with ThreadPoolExecutor(WORKERS) as pool:
        scores = list(pool.map(one, slices))
    for s, r in zip(slices, scores):
        unresolved += r < 0
        r = max(r, 1) if s.dist is not None else r
        s.rank = max(r, 2) if (s.ops or s.path_ops) and r >= 1 else r
    return unresolved


def read_slices(slices: list[CoreSlice], adapter: ModelAdapter, budget: Budget, model: str, cache: ContentHashCache | None) -> ReadResult:
    res = ReadResult(ranked=len(slices))
    res.unresolved += rank_slices(slices, adapter, budget, model, cache)
    order = sorted((s for s in slices if s.rank >= 1), key=lambda s: (-priority(s), s.id))
    res.read = len(order)

    def one(s: CoreSlice) -> tuple[CoreSlice, Any]:
        return s, run_structured(adapter, budget, kind="core-read", model=model, prefix=P.READ_SYSTEM, content=P.read_message(s.file, s.name, s.code, s.ops + s.path_ops),
                                 output=P.ReadOut, max_output_tokens=900, describe=f"read {s.id}", cache=cache)

    with ThreadPoolExecutor(WORKERS) as pool:
        reads = list(pool.map(one, order))
    for s, out in reads:
        if out.value is None:
            res.unresolved += 1
            continue
        code = norm(code_only(s.code))
        for c in out.value.concerns:
            res.claims.append(Claim(
                s.id, s.file, s.name, c.exploit, c.quote, c.severity, c.confidence, c.source_kind, c.source_quote,
                quote_verified=bool(norm(c.quote)) and norm(c.quote) in code,
            ))
    return res


def apply_trust_gate(res: ReadResult, by_id: dict[str, CoreSlice], map_kinds: dict[str, set[str]], callers: "CallerGate | None" = None) -> None:
    for c in res.claims:
        if not c.quote_verified:
            continue
        s = by_id[c.slice_id]
        kinds: set[str] = set(map_kinds.get(s.id, set()))
        for p in s.path_ids:
            kinds |= map_kinds.get(p, set())
        c.gate = gate(c.source_kind, c.source_quote, code_only(s.code), kinds)
        if callers is not None and c.gate.keep and c.gate.map_check == "unconfirmed":
            c.gate = callers.decide(s.id, c.source_quote, c.gate)  # follow the callers up the call graph


def refute_claims(res: ReadResult, by_id: dict[str, CoreSlice], adapter: ModelAdapter, budget: Budget, model: str, cache: ContentHashCache | None) -> None:
    """Try to knock down each claim that passed the quote check and the trust gate, most confident first."""
    live = sorted((c for c in res.claims if c.quote_verified and c.gate is not None and c.gate.keep), key=lambda c: -c.confidence)

    def one(c: Claim) -> Any:
        s = by_id[c.slice_id]
        return run_structured(adapter, budget, kind="core-refute", model=model, prefix=P.REFUTE_SYSTEM,
                              content=P.refute_message(s.file, s.name, s.code, c.exploit, c.quote, c.source_kind, c.source_quote),
                              output=P.RefuteOut, max_output_tokens=300, describe=f"refute {c.slice_id}", cache=cache)

    with ThreadPoolExecutor(WORKERS) as pool:
        verdicts = list(pool.map(one, live))
    for c, out in zip(live, verdicts):
        if out.value is None:
            res.unresolved += 1
            continue
        c.verdict, c.verdict_reason = out.value.verdict, out.value.reason
