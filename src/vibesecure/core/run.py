"""The core scan: map-lite -> slice selection -> reader -> trust gate -> refuter -> report.

A new, additive scan mode (`vibesecure scan --core`). The full pipeline (`scan` without the flag) is untouched and stays the default.
The third-party scanners are an optional side layer: Gitleaks always runs (the reader must never be sent a secret), the rest only
with `--with-scanners`.
"""

import json
import sys
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from time import perf_counter
from typing import Any

from vibesecure.cache.content_hash_cache import ContentHashCache, default_cache_dir
from vibesecure.core.lite import LiteMap, build_lite, flows_in_scope, make_tracer
from vibesecure.core.origins import CallerGate
from vibesecure.core.read import ReadResult, apply_trust_gate, read_slices, refute_claims
from vibesecure.core.select import CoreSlice, SliceSelector
from vibesecure.graph.sqlite_store import SqliteGraphStore
from vibesecure.l0.binaries import Fetcher, download
from vibesecure.l0.coverage import list_files
from vibesecure.l0.scan import L0Result, run_l0
from vibesecure.l1.pipeline import ModelSetup, model_setup
from vibesecure.l1.registry import Fetch, http_fetch
from vibesecure.l1.resolve.tsbinary import ensure_tsserver
from vibesecure.model.budget import Budget

CORE_REPORT = "core-report.json"
READ_SHARE = 0.70  # of the money left after the map; the refuter gets the rest plus whatever reading leaves over


@dataclass
class CoreResult:
    target: str
    models_note: str
    slices: list[CoreSlice] = field(default_factory=list)
    read: ReadResult = field(default_factory=ReadResult)
    stages: list[dict[str, Any]] = field(default_factory=list)  # {"stage", "seconds", "usd"}
    sinks_total: int = 0
    sinks_in_scope: int = 0
    skipped_over_budget: int = 0
    total_usd: float = 0.0
    cap_usd: float = 0.0
    scanners_note: str = ""

    def counts(self) -> dict[str, int]:
        c = self.read.claims
        return {
            "slices": len(self.slices), "slices_read": self.read.read, "claims": len(c),
            "quote_verified": sum(x.quote_verified for x in c),
            "dropped_by_trust_gate": sum(x.gate is not None and not x.gate.keep for x in c),
            "refuted": sum(x.verdict == "refuted" for x in c), "holds": sum(x.verdict == "holds" for x in c),
            "unclear": sum(x.verdict == "unclear" for x in c),
            "unrefuted": sum(x.quote_verified and x.gate is not None and x.gate.keep and not x.verdict for x in c),
        }

    def surviving(self) -> list[Any]:
        return sorted((x for x in self.read.claims if x.verdict in ("holds", "unclear")), key=lambda x: (x.verdict != "holds", -x.confidence))


def run_core(
    target: Path,
    out_dir: Path,
    cache_dir: Path | None = None,
    fetch: Fetcher = download,
    models: ModelSetup | None = None,
    use_model: bool = True,
    metadata_fetch: Fetch | None = http_fetch,
    typescript_server: bool = False,
    with_scanners: bool = False,
    max_cost_usd: float = 2.0,
    log: Callable[[str], None] = lambda m: print(m, file=sys.stderr, flush=True),
) -> CoreResult:
    cache_dir = cache_dir or default_cache_dir()
    out_dir.mkdir(parents=True, exist_ok=True)
    files = list_files(target)
    log(f"Core scan of {len(files)} files: {'all scanners' if with_scanners else 'Gitleaks only (secret redaction)'}...")
    started = perf_counter()
    l0: L0Result = run_l0(target, out_dir / "l0", cache_dir, fetch=fetch, only=None if with_scanners else ("gitleaks",))
    l0_seconds = perf_counter() - started
    setup = models or model_setup(use_model)
    budget = Budget(max_cost_usd=max_cost_usd, hard_cap_usd=max_cost_usd)
    budgets = [budget]
    store = SqliteGraphStore(out_dir / "graph.db")
    cache = ContentHashCache(out_dir / "cache")
    res = CoreResult(str(target), setup.note, cap_usd=max_cost_usd)
    res.scanners_note = "; ".join(f"{r.tool} {r.status.value}" for r in l0.runs)
    res.stages.append({"stage": "scanners (" + ("all" if with_scanners else "gitleaks only") + ")", "seconds": round(l0_seconds, 1), "usd": 0.0})
    try:
        lite: LiteMap = build_lite(
            target, files, store, cache, l0, setup, budget, fetch=metadata_fetch, work_dir=cache_dir / "work",
            ts_server=(lambda: ensure_tsserver(cache_dir, fetch)) if typescript_server else None,
            progress=lambda phase, secs: log(f"  [{phase}: {secs:.0f}s]"),
        )
        clock = lite.clock
        clock.spend = lambda: sum(b.cost_usd for b in budgets)
        selector = SliceSelector(store, target, lite.redact)
        res.slices = selector.select()
        clock.mark("slice selection")
        flows_in_scope(lite, store, selector.flow_scope(res.slices))
        selector.mark_untrusted(res.slices)
        res.sinks_total, res.sinks_in_scope = lite.sinks_total, lite.sinks_in_scope
        clock.mark("flows inside the slices")
        if setup.adapter is None:
            log(f"  no model ({setup.note}): slices selected, nothing read")
        else:
            by_id = {s.id: s for s in res.slices}
            left = max(0.0, max_cost_usd - budget.cost_usd)
            read_b = Budget(max_cost_usd=left * READ_SHARE, hard_cap_usd=left * READ_SHARE)
            budgets.append(read_b)
            res.read = read_slices(res.slices, setup.adapter, read_b, setup.model, cache)
            clock.mark("rank and read (model)")
            apply_trust_gate(res.read, by_id, selector.source_kinds_by_function(), CallerGate(lite, make_tracer(lite), selector.callers))
            clock.mark("trust gate")
            left = max(0.0, max_cost_usd - budget.cost_usd - read_b.cost_usd)
            ref_b = Budget(max_cost_usd=left, hard_cap_usd=left)
            budgets.append(ref_b)
            refute_claims(res.read, by_id, setup.adapter, ref_b, setup.model, cache)
            clock.mark("refute (model)")
        for name, secs in clock.seconds.items():
            res.stages.append({"stage": name, "seconds": round(secs, 1), "usd": round(clock.dollars.get(name, 0.0), 5)})
        res.total_usd = sum(b.cost_usd for b in budgets)
        res.skipped_over_budget = sum(len(b.skipped) for b in budgets)
        res.stages.insert(0, {"stage": "TOTAL (scanners + map + read)", "seconds": round(l0_seconds + sum(clock.seconds.values()), 1), "usd": round(res.total_usd, 5)})
    finally:
        store.close()
        cache.close()
    write_report(out_dir, res)
    return res


def write_report(out_dir: Path, res: CoreResult) -> Path:
    doc = {
        "format": "core-1", "target": res.target, "models": res.models_note, "counts": res.counts(),
        "cost": {"total_usd": round(res.total_usd, 5), "cap_usd": res.cap_usd, "skipped_over_budget": res.skipped_over_budget},
        "stages": res.stages, "scanners": res.scanners_note,
        "flows": {"risky_calls_total": res.sinks_total, "risky_calls_with_flows_computed": res.sinks_in_scope},
        "slices": [{"id": s.id, "file": s.file, "why": s.why, "dist": s.dist, "untrusted": s.untrusted, "rank": s.rank} for s in res.slices],
        "surviving_claims": [c.as_dict() for c in res.surviving()],
        "dropped_by_trust_gate": [c.as_dict() for c in res.read.claims if c.gate is not None and not c.gate.keep],
        "refuted": [c.as_dict() for c in res.read.claims if c.verdict == "refuted"],
        "quote_not_found": [c.as_dict() for c in res.read.claims if not c.quote_verified],
        "unrefuted": [c.as_dict() for c in res.read.claims if c.quote_verified and c.gate is not None and c.gate.keep and not c.verdict],
    }
    path = out_dir / CORE_REPORT
    path.write_text(json.dumps(doc, indent=1), encoding="utf-8")
    return path


def print_core(res: CoreResult, report: Path) -> None:
    c = res.counts()
    print(f"\nCore scan: {res.target}\n  models: {res.models_note}")
    print(f"  {c['slices']} slice(s) selected, {c['slices_read']} read; {c['claims']} claim(s): {c['quote_verified']} quote-verified, "
          f"{c['dropped_by_trust_gate']} dropped by the trust gate, {c['refuted']} refuted, {c['holds']} hold, {c['unclear']} unclear, {c['unrefuted']} without a verdict")
    print(f"  flows computed for {res.sinks_in_scope} of {res.sinks_total} risky call(s) (inside the slices only)")
    print("  stage                                  seconds   model cost")
    for s in res.stages:
        print(f"  {s['stage']:<38} {s['seconds']:>7}   ${s['usd']:.4f}")
    if res.skipped_over_budget:
        print(f"  {res.skipped_over_budget} model call(s) skipped: budget ran out (cap ${res.cap_usd:.2f})")
    for cl in res.surviving()[:20]:
        print(f"  [{cl.verdict:<7}] {cl.severity:<6} {cl.file} {cl.name}: {cl.exploit[:160]}")
        print(f"            source: {cl.source_kind} ({cl.gate.map_check if cl.gate else '-'})")
    drops = [x for x in res.read.claims if x.gate is not None and not x.gate.keep]
    for cl in drops[:10]:
        print(f"  dropped  {cl.file} {cl.name}: {cl.gate.reason if cl.gate else ''}")
    if len(drops) > 10:
        print(f"  ... and {len(drops) - 10} more drops (reasons in {report.name})")
    print(f"  written: {report}")
    print("  Counts above are by "+ ", ".join(f"{k} {v}" for k, v in Counter(x.source_kind for x in res.read.claims).most_common(4)) + " (claimed source kinds)" if res.read.claims else "")
