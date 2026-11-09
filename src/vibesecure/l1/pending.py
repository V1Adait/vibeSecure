"""Work that is waiting for a judgement nobody has given yet: the "pending review" list.

A scan answers what it can from the code and the reviewed knowledge packs. Whatever needs a
judgement it could not make from the code and the knowledge packs (or an answer that failed the checks) is
listed here instead of being guessed at or silently left out. The list is what the scan
hands to the user's coding agent (the front door, phase 5), and what the report shows as
"unreviewed". Every item has a stable id so an answer can be matched to it later.

Kinds:
- `label_call`: a library function the scan found called, that no knowledge pack covers and nothing
  has labelled (what does it do: run a command, write a file, check who is calling...). Only functions a path could
  need are asked (coverage step 3, l1/harness/label_needs.py); in `pending.json` they are grouped into one
  `label_package` worksheet per package, for one subagent, and the answer is stored per function.
- `classify_package`: a package the code uses that nothing has classified.
- `role`: a repo function on a request's way in that nobody has said is or is not a check (D10).
- `judge`: a possible finding the checks marked ambiguous and nobody has read.
- `resolve_call`: a call a check could not follow while examining a path (which function does this
  call run?), found by the check itself (D3, option A): only calls that block a path are asked about.
- `agent`: a loop around a model call, or a model call handed tools, that nobody has said is or is not an
  agent (does the model choose tools to run; what limits the steps; does a person approve).
- `review_path`: one way in -> dangerous operation path nobody has reviewed (coverage decision 1), with the code of
  every step on it and the fixed questions (l2/paths.py). Each item stands alone: one subagent can answer it.
- `prompt_rules`: a prompt given to a model call whose tools or output can do something dangerous (coverage decision 5):
  list every rule it states and the line of code that enforces each, or none (l2/prompt_rules.py).
- `refute`: a high, critical or unrated claim from a `review_path` answer that passed the checks, for a different
  subagent to try to refute (coverage decision 2). It carries the claim and the path, not the first answer's reasoning.

A scan with nothing pending has had every judgement it asked for answered, by a knowledge pack or
the agent. It still says nothing about what it did not ask.
"""

from dataclasses import dataclass
from typing import Literal

from vibesecure.l1.answers import shared_version
from vibesecure.l1.classify import ClassifiedPackage, pick_use_sites
from vibesecure.l1.usage import UseSite
from vibesecure.l1.labels import STDLIB, LabelResult, _wanted, label_package
from vibesecure.l1.resolve.callgraph import CodeGraph, ExternalCall

Kind = Literal["label_call", "label_package", "classify_package", "role", "judge", "resolve_call", "agent", "review_path", "refute", "prompt_rules"]
MAX_ITEMS = 500
KINDS: tuple[Kind, ...] = ("label_call", "label_package", "classify_package", "role", "judge", "resolve_call", "agent", "review_path", "refute", "prompt_rules")


@dataclass(frozen=True)
class PendingItem:
    kind: Kind
    id: str  # stable: built from names, never from a line number
    subject: str
    why: str
    file: str = ""
    line: int = 0
    end_line: int = 0  # 0: the item's code is read around `line` as before
    detail: str = ""  # extra context shown with the code (an agent loop's call sites, D1, D2...)
    version: str | None = None  # label and classify items: the package version an answer is shared under (None: not shared)
    spans: tuple[tuple[str, int, int], ...] = ()  # path items: (file, first line, last line) of every block of code shown
    # path items: code outside the path's own steps, (file, first line, last line, "gate" or "context", why shown). A gate
    # is code that code confirmed runs before the operation on this path; context is shown only to help, never evidence.
    gates: tuple[tuple[str, int, int, str, str], ...] = ()
    # prompt_rules items (and their refutations): labelled blocks of code, (label, file, first line, last line, what it is)
    blocks: tuple[tuple[str, str, int, int, str], ...] = ()
    claim_from: str = ""  # refute items: the item whose answer made the claim; a different subagent must answer this one
    severity: str = ""  # path items: the path's severity, decided by code
    rejected: str = ""  # why the agent's last answer to this item was rejected: the item is asked again


def _unlabelled(code_graph: CodeGraph, labels: LabelResult, classified: list[ClassifiedPackage]) -> dict[tuple[str, str], list[ExternalCall]]:
    """(package, symbol) -> its call sites in code order, for every library function worth a label nobody has given."""
    by_key = {c.key: c for c in classified}
    out: dict[tuple[str, str], list[ExternalCall]] = {}
    for ext in sorted(code_graph.externals, key=lambda e: (e.file, e.start_byte)):
        pkg = label_package(ext)
        if not pkg or (pkg, ext.symbol, ext.derived) in labels.labels or ext.via == "decorator":
            continue
        if not _wanted(pkg, by_key) or (ext.package == STDLIB and not _interesting_stdlib(ext.symbol)):
            continue
        out.setdefault((pkg, ext.symbol), []).append(ext)
    return out


def labels_not_asked(code_graph: CodeGraph | None, labels: LabelResult, classified: list[ClassifiedPackage], needed: frozenset[tuple[str, int]] | None) -> dict[str, int]:
    """Package -> library functions not asked about because no path could need them (coverage step 3): every call to
    them has constant arguments and a result nobody uses. Reported, never hidden."""
    if code_graph is None or needed is None:
        return {}
    out: dict[str, int] = {}
    for (pkg, _), sites in _unlabelled(code_graph, labels, classified).items():
        if not any((x.file, x.end_byte) in needed for x in sites):
            out[pkg] = out.get(pkg, 0) + 1
    return dict(sorted(out.items()))


def collect_pending(
    code_graph: CodeGraph | None, labels: LabelResult, classified: list[ClassifiedPackage], unreviewed_roles: list[str],
    uses: dict[str, list[UseSite]] | None = None, versions: dict[str, str] | None = None, needed: frozenset[tuple[str, int]] | None = None,
) -> list[PendingItem]:  # fmt: skip
    """`needed`: the calls a path could need a label for (l1/harness/label_needs.py); None asks about every call."""
    items: list[PendingItem] = []
    why_unlabelled = "no knowledge pack covers it, and your coding agent has not labelled it yet"
    versions = versions or {}
    if code_graph is not None:
        for (pkg, symbol), calls in _unlabelled(code_graph, labels, classified).items():
            wanted = calls if needed is None else [x for x in calls if (x.file, x.end_byte) in needed]
            if not wanted:
                continue  # counted by labels_not_asked
            ext = wanted[0]  # the site shown is one a path could need
            items.append(PendingItem("label_call", f"label:{pkg}:{symbol}", f"{pkg} {symbol}", why_unlabelled, ext.file, ext.start_line,
                                     version=shared_version(pkg, versions.get(pkg))))  # fmt: skip
    for c in sorted(classified, key=lambda c: c.key):
        if c.state.value in ("used", "imported_for_effect") and c.status in ("unclassified", "unresolved"):
            sites = pick_use_sites((uses or {}).get(c.key, []))  # the first site a classifier would be shown
            items.append(PendingItem("classify_package", f"classify:{c.key}", c.key, c.reason or "nothing has classified this package",
                                     sites[0].file if sites else "", sites[0].start_line if sites else 0, version=shared_version(c.key, versions.get(c.key))))  # fmt: skip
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
    # Built-ins come as `builtins.open`, `builtins.eval`: without the prefix removed they never matched, and the agent was
    # never asked about the calls that matter most.
    return symbol.removeprefix("builtins.").startswith(_INTERESTING)


def count_by_kind(items: list[PendingItem]) -> dict[str, int]:
    return {k: n for k in KINDS if (n := sum(1 for i in items if i.kind == k))}


__all__ = ["KINDS", "PendingItem", "collect_pending", "count_by_kind", "labels_not_asked"]
