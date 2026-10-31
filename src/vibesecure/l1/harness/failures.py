"""The failure grid (note 39, D11): what the code around a labelled call does when that call fails.

For every labelled call (library calls and the repo's own functions labelled by role), the function
that makes it is read with the control-flow graph and the call gets an `on_failure` attribute:
`propagates`, `caught_and_stops`, `caught_and_continues` (the handler rejoins the code the success
path runs next: the call's failure is treated like success) or `unlocated`, with `typed` (every
handler names an exception type, so it may not catch this one) and what the handlers return.

This is a fact, not a verdict. Carrying on after a failed log write is fine; carrying on after a
failed identity check is failing open. The checks decide which is which (`check-fails-open`).
"""

from typing import Any

from vibesecure.l1.gaps import ANALYSIS_FAILED, Gap
from vibesecure.l1.operations import OperationGraph
from vibesecure.l1.resolve.callgraph import CodeGraph
from vibesecure.l1.resolve.controlflow import CFG, build_cfg, find_function, on_failure
from vibesecure.schema.graph import EdgeType


def failure_grid(cg: CodeGraph, operations: OperationGraph, unanalysed: list[Gap] | None = None) -> dict[str, dict[str, Any]]:
    """operation node id -> {"on_failure": ...}, for the calls whose function could be read.

    A crash while reading one function's control flow marks that function unanalysed (a gap in `unanalysed`) and the
    rest carry on: a missing fact is `unlocated`, never read as safe."""
    caller_of = {e.target: e.source for e in operations.edges if e.type == EdgeType.INVOKES and "operation" in e.attrs}
    cfgs: dict[str, CFG | None] = {}
    out: dict[str, dict[str, Any]] = {}
    failed: set[str] = set()
    for op in operations.nodes:
        span = op.evidence.span
        function = caller_of.get(op.id)
        d = cg.definitions.get(function) if function else None
        if span is None or span.start_byte is None or span.end_byte is None or d is None or d.kind != "function":
            continue
        if d.id in failed:
            continue
        try:
            if d.id not in cfgs:
                pf = cg.parsed.get(d.file)
                fn = find_function(pf, d.start_byte, d.end_byte) if pf is not None else None
                cfgs[d.id] = build_cfg(pf, fn) if pf is not None and fn is not None else None
            cfg = cfgs[d.id]
            if cfg is not None:
                out[op.id] = {"on_failure": on_failure(cfg, (span.start_byte, span.end_byte))}
        except Exception as exc:  # noqa: BLE001 - our analysis bug must not take the scan down
            failed.add(d.id)
            for stale in [o for o, f in caller_of.items() if f == d.id]:
                out.pop(stale, None)  # nothing half-read from this function
            if unanalysed is not None:
                unanalysed.append(Gap(f"{d.file}: control flow of {d.id.split('::')[-1]} not analysed ({type(exc).__name__}: {exc})", ANALYSIS_FAILED, d.id, d.file, 0, type(exc).__name__))
    return out
