"""Work that is waiting for a judgement nobody has given yet: the "pending review" list.

A scan answers what it can from the code and the reviewed knowledge packs. Whatever needs a
judgement it could not get (no model key, the money cap, a model answer that failed the checks) is
listed here instead of being guessed at or silently left out. The list is what a model-less scan
hands to the user's coding agent (the front door, phase 5), and what the report shows as
"unreviewed". Every item has a stable id so an answer can be matched to it later.

Kinds:
- `label_call`: a library function the scan found called, that no knowledge pack covers and nothing
  has labelled (what does it do: run a command, write a file, check who is calling...).
- `classify_package`: a package the code uses that nothing has classified.
- `role`: a repo function on a request's way in that nobody has said is or is not a check (D10).
- `judge`: a possible finding the checks marked ambiguous and nobody has read.
- `resolve_call`: a call a check could not follow while examining a path (which function does this
  call run?), found by the check itself (D3, option A): only calls that block a path are asked about.

A scan with nothing pending has had every judgement it asked for answered, by a pack, a model or
the agent. It still says nothing about what it did not ask.
"""

from dataclasses import dataclass
from typing import Literal

from vibesecure.l1.classify import ClassifiedPackage, pick_use_sites
from vibesecure.l1.usage import UseSite
from vibesecure.l1.labels import STDLIB, LabelResult, _wanted, label_package
from vibesecure.l1.resolve.callgraph import CodeGraph

Kind = Literal["label_call", "classify_package", "role", "judge", "resolve_call"]
MAX_ITEMS = 500
KINDS: tuple[Kind, ...] = ("label_call", "classify_package", "role", "judge", "resolve_call")


@dataclass(frozen=True)
class PendingItem:
    kind: Kind
    id: str  # stable: built from names, never from a line number
    subject: str
    why: str
    file: str = ""
    line: int = 0


def collect_pending(
    code_graph: CodeGraph | None, labels: LabelResult, classified: list[ClassifiedPackage], unreviewed_roles: list[str],
    has_model: bool, uses: dict[str, list[UseSite]] | None = None,
) -> list[PendingItem]:  # fmt: skip
    items: list[PendingItem] = []
    why_unlabelled = "no knowledge pack covers it, and no model or coding agent has labelled it" if not has_model else "the model could not label it"
    if code_graph is not None:
        by_key = {c.key: c for c in classified}
        seen: set[tuple[str, str]] = set()
        for ext in sorted(code_graph.externals, key=lambda e: (e.file, e.start_byte)):
            pkg = label_package(ext)
            key = (pkg, ext.symbol)
            if not pkg or key in seen or (pkg, ext.symbol, ext.derived) in labels.labels or ext.via == "decorator":
                continue
            if not _wanted(pkg, by_key) or (ext.package == STDLIB and not _interesting_stdlib(ext.symbol)):
                continue
            seen.add(key)
            items.append(PendingItem("label_call", f"label:{pkg}:{ext.symbol}", f"{pkg} {ext.symbol}", why_unlabelled, ext.file, ext.start_line))
    for c in sorted(classified, key=lambda c: c.key):
        if c.state.value in ("used", "imported_for_effect") and c.status in ("unclassified", "unresolved"):
            sites = pick_use_sites((uses or {}).get(c.key, []))  # the first site a classifier would be shown
            items.append(PendingItem("classify_package", f"classify:{c.key}", c.key, c.reason or "nothing has classified this package",
                                     sites[0].file if sites else "", sites[0].start_line if sites else 0))  # fmt: skip
    for function in sorted(unreviewed_roles):
        file = function.split("::", 1)[0]
        items.append(PendingItem("role", f"role:{function}", function, "nobody has said whether this function checks identity, permission or input", file))
    return items[:MAX_ITEMS]


# Standard-library modules whose calls can matter to a security review. The rest of the standard
# library (strings, math, collections...) is not worth asking about when nobody is going to answer.
_INTERESTING = ("subprocess", "os.system", "os.popen", "os.remove", "os.unlink", "os.rename", "os.makedirs", "os.chmod", "shutil", "pickle", "marshal",
                "eval", "exec", "compile", "open", "socket", "urllib", "http", "ftplib", "smtplib", "sqlite3", "tempfile", "pathlib", "glob", "zipfile", "tarfile",
                "ssl", "hashlib", "hmac", "secrets", "random", "yaml", "json", "xml", "logging", "asyncio", "threading", "multiprocessing", "concurrent", "importlib")  # fmt: skip


def _interesting_stdlib(symbol: str) -> bool:
    return symbol.startswith(_INTERESTING)


def count_by_kind(items: list[PendingItem]) -> dict[str, int]:
    return {k: n for k in KINDS if (n := sum(1 for i in items if i.kind == k))}


__all__ = ["KINDS", "PendingItem", "collect_pending", "count_by_kind"]
