"""The gap ledger: everything the scan could not place, as data.

A `Gap` is a string (the message the report prints, and what older code and tests compare) that
also carries what it is about: a kind, the node or function concerned, and where. The ledger
collects them from every stage so the report can count them per kind, step 4 can send the ones
worth a model's attention to the right resolver, and the benchmark can measure coverage. A gap that
stays after step 4 is reported as unresolved; nothing missing is ever read as safe.
"""

from collections import Counter
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from vibesecure.l1.classify import ClassifiedPackage
    from vibesecure.l1.entrypoints import EntryResult
    from vibesecure.l1.harness import HarnessResult
    from vibesecure.l1.inventory import Inventory
    from vibesecure.l1.resolve.callgraph import CodeGraph

# Kinds. Each has a resolver in step 4 (a model, with checked claims) or stays a reported gap.
UNRESOLVED_CALL = "unresolved_call"  # a call through a value the resolver could not follow
UNKNOWN_ENTRY = "unknown_entry"  # an uncalled function whose parameters reach a risky call
PROMPT_UNTRACED = "prompt_untraced"
TRACE_CUT = "trace_cut"
STORE_UNNAMED = "store_unnamed"
AGENT_UNJUDGED = "agent_unjudged"
HANDLER_UNRESOLVED = "handler_unresolved"
NO_ROUTES = "no_routes"
PACKAGE_UNCLASSIFIED = "package_unclassified"
FILE_EXCLUDED = "file_excluded"  # minified, too large, unreadable or failed to parse
DYNAMIC_IMPORT = "dynamic_import"
ROLE_UNREVIEWED = "role_unreviewed"  # a function on a request path that nobody (no model, no budget) has said is or is not a check
ANALYSIS_FAILED = "analysis_failed"  # our own analysis crashed on this function or stage; the scan went on without it, and the verdict says so

# Calls through these are unresolved because the callee is chosen at run time, so a model can pick
# among repo functions; anything else (a missing name, a builtin) has nothing to choose from.
DYNAMIC_REASONS = frozenset({"field", "container", "callback", "closure", "variable", "dynamic", "attribute of self"})



def is_dynamic(reason: str) -> bool:
    """Whether a call was left unresolved because its target is chosen at run time."""
    return reason in DYNAMIC_REASONS or reason.startswith("untyped")


class Gap(str):
    kind: str
    subject: str
    file: str
    line: int
    detail: str

    def __new__(cls, text: str, kind: str, subject: str = "", file: str = "", line: int = 0, detail: str = "") -> "Gap":
        obj = super().__new__(cls, text)
        obj.kind, obj.subject, obj.file, obj.line, obj.detail = kind, subject, file, line, detail
        return obj


@dataclass
class Ledger:
    gaps: list[Gap] = field(default_factory=list)

    def by_kind(self) -> Counter[str]:
        return Counter(g.kind for g in self.gaps)

    def of(self, kind: str) -> list[Gap]:
        return [g for g in self.gaps if g.kind == kind]

    def summary(self) -> str:
        counts = self.by_kind()
        return ", ".join(f"{n} {k.replace('_', ' ')}" for k, n in counts.most_common()) or "none"


def build_ledger(
    cg: "CodeGraph | None",
    inventory: "Inventory",
    classified: "list[ClassifiedPackage]",
    entry: "EntryResult",
    harness: "HarnessResult",
) -> Ledger:
    gaps: list[Gap] = [*entry.gaps, *harness.gaps]
    if cg is not None:
        for u in cg.unresolved:
            gaps.append(Gap(f"{u.site.file}:{u.site.start_line}: call through {u.site.callee.text[:60]} not resolved ({u.reason})", UNRESOLVED_CALL,
                            u.site.caller, u.site.file, u.site.start_line, u.reason))  # fmt: skip
        for file, why in sorted(cg.stats.excluded.items()):
            gaps.append(Gap(f"{file}: not analysed ({why})", FILE_EXCLUDED, file, file, 1, why))
    for file in inventory.syntax_error_files:
        gaps.append(Gap(f"{file}: could not be parsed", FILE_EXCLUDED, file, file, 1, "syntax error"))
    for file in inventory.notebook_files:
        gaps.append(Gap(f"{file}: notebook read for imports and use sites only (no call graph or flow analysis)", FILE_EXCLUDED, file, file, 1, "notebook"))
    for spec in inventory.unresolved_dynamic_imports:
        gaps.append(Gap(f"dynamic import not resolved: {spec}", DYNAMIC_IMPORT, spec))
    for c in classified:
        if c.status in ("unclassified", "unresolved"):
            gaps.append(Gap(f"{c.key}: package not classified ({c.reason or c.status})", PACKAGE_UNCLASSIFIED, c.key, detail=c.reason or c.status))
    return Ledger(gaps)
