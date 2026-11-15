"""Every place in the repository where a dangerous operation happens (a "site"), listed by code so a reviewer gives each
one a verdict (decided 2026-11-14: the review's judgement skipped whole areas and differed between runs).

Our own inventory rules (l2/sink_rules/, never run as findings) are run with the Opengrep binary the code scanners already
use, hardened the same way. Test, docs and example folders are left out. Sinks a reviewer reports that the rules do not
know are kept per repository in the cache and added on the next scan, once their quote is found again.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections import defaultdict
from pathlib import Path
from typing import Any

from vibesecure.l0.coverage import classify
from vibesecure.l0.runner import run

RULES = Path(__file__).resolve().parent / "sink_rules"
CLASSES = {  # class -> (what a reviewer looks for, the OWASP ids it covers)
    "file": ("a file path that untrusted input can steer: traversal (../), absolute paths, symbolic links, archive entries (zip slip)", ["A01"]),
    "exec": ("a command, code or module that untrusted input can choose or change: shell, arguments and flags, eval, dynamic imports", ["A05", "LLM05", "ASI05"]),
    "deserialise": ("data from outside deserialised in a way that runs code", ["A08"]),
    "network": ("an outbound request whose address untrusted input can steer (SSRF, internal and cloud metadata addresses)", ["A01"]),
    "template": ("untrusted text rendered as a template or HTML (template injection, XSS)", ["A05", "LLM05"]),
    "sql": ("a SQL statement that untrusted input can change", ["A05"]),
    "extra": ("a dangerous operation an earlier review found that the rules do not list", []),
}
TEST = re.compile(r"(^|/)(tests?|__tests__|testing|docs?|examples?|samples?|benchmarks?|fixtures?)(/|$)|(^|/)test_[^/]*\.py$|_test\.py$|\.(test|spec)\.[jt]sx?$", re.I)
EXTRA_FILE = "review-sinks.json"


def _in_scope(rel: str) -> bool:
    return not TEST.search(rel) and classify(rel)[0] != "vendored"


def parse(raw: dict[str, Any], root: Path) -> list[dict[str, Any]]:
    """The sites in Opengrep's output: {"cls", "file", "line", "code"}, one per class and line, in file order."""
    seen: set[tuple[str, str, int]] = set()
    sites = []
    base = root.resolve()
    for r in raw.get("results") or []:
        try:
            rel = Path(str(r["path"])).resolve().relative_to(base).as_posix()
            line = int(r["start"]["line"])
        except (KeyError, TypeError, ValueError):
            continue
        cls = str(r.get("check_id") or "").split(".")[-2]
        if cls not in CLASSES or not _in_scope(rel) or (cls, rel, line) in seen:
            continue
        seen.add((cls, rel, line))
        code = " ".join(str((r.get("extra") or {}).get("lines") or "").split())[:200]
        sites.append({"cls": cls, "file": rel, "line": line, "code": code})
    return sorted(sites, key=lambda s: (s["cls"], s["file"], s["line"]))


def find(binary: Path, repo: Path, work: Path, timeout: float = 900.0) -> tuple[list[dict[str, Any]], str]:
    """(sites, "" or why there are none)."""
    work.mkdir(parents=True, exist_ok=True)
    cmd = [str(binary), "scan", "--config", str(RULES), "--json", "--quiet", "--disable-version-check", "--disable-nosem",
           "--x-ignore-semgrepignore-files", str(repo)]  # fmt: skip
    result = run(cmd, cwd=work, timeout=timeout)
    if result.timed_out:
        return [], f"the site list timed out after {timeout:.0f}s"
    try:
        return parse(json.loads(result.stdout), repo), ""
    except ValueError:
        return [], f"the site list could not be read (exit {result.returncode})"


def _key(repo: Path) -> str:
    return hashlib.sha256(str(repo.resolve()).lower().encode()).hexdigest()[:16]


def load_extra(cache_dir: Path, repo: Path) -> list[dict[str, Any]]:
    try:
        saved = json.loads((cache_dir / EXTRA_FILE).read_text(encoding="utf-8")).get(_key(repo)) or []
    except (OSError, ValueError, AttributeError):
        return []
    return [s for s in saved if isinstance(s, dict) and s.get("file") and s.get("quote")]


def save_extra(cache_dir: Path, repo: Path, extra: list[dict[str, Any]]) -> None:
    """Add checked extra sinks for this repository (file, line, quote), keeping earlier ones."""
    path = cache_dir / EXTRA_FILE
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        data = data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        data = {}
    known = {(s["file"], s["quote"]) for s in data.get(_key(repo)) or []}
    data[_key(repo)] = (data.get(_key(repo)) or []) + [s for s in extra if (s["file"], s["quote"]) not in known]
    cache_dir.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=1), encoding="utf-8")


def batches(sites: list[dict[str, Any]], size: int = 30) -> list[tuple[str, list[dict[str, Any]]]]:
    """Sites by class, in batches that keep a file's sites together, each site with an id like "s12"."""
    by_cls: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for i, s in enumerate(sites):
        by_cls[s["cls"]].append({**s, "id": s.get("id") or f"s{i + 1}"})
    out: list[tuple[str, list[dict[str, Any]]]] = []
    for cls, items in by_cls.items():
        chunk: list[dict[str, Any]] = []
        for s in items:
            if len(chunk) >= size and chunk[-1]["file"] != s["file"]:
                out.append((cls, chunk))
                chunk = []
            chunk.append(s)
        if chunk:
            out.append((cls, chunk))
    return out
