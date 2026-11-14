"""Every checked finding goes to a refuter that tries to prove it wrong (the user's rule, 2026-11-14).

Code builds each refuter's input: the claim and the cited lines with a little around them, so the refuter starts small
and reads more only when it must. A "refuted" verdict counts only with a quote of the code that refutes it, found in the
repository by code; without one the finding is kept, marked unsure. Dismissed findings are kept in the report with the
reason, so the refuter can be checked too.

A finding that is true but noise (no realistic attacker or harm, or a repeat of what a scanner reports by itself) is
dismissed too, with the refuter's reason (the user chose this, 2026-11-14). Not a critical or high one: calling those
noise keeps them, marked unsure, because missing a real one costs more than showing one too many.
"""

from __future__ import annotations

import json
import re
from typing import Any

from vibesecure.l2.verify import Repo
from vibesecure.schema.finding import Finding, Severity

BATCH = 6  # claims per refuter run
CONTEXT = 12  # lines shown around each cited line
CONFIDENCE = {"stands": 0.85, "unsure": 0.5}


def _excerpt(repo: Repo, rel: str, start: int, end: int) -> str:
    lines = (repo.text(rel) or "").splitlines()
    a, b = max(1, start - CONTEXT), min(len(lines), end + CONTEXT)
    return "\n".join(f"{n:>5} | {lines[n - 1]}" for n in range(a, b + 1))


def claim_text(repo: Repo, ref: str, f: Finding) -> str:
    places = [(f.evidence.file, f.evidence.start_line, f.evidence.end_line)]
    for step in f.attrs.get("path") or []:  # type: ignore[union-attr]
        if isinstance(step, dict):
            places.append((str(step["file"]), int(str(step["line"])), int(str(step["line"]))))
    seen: set[tuple[str, int, int]] = set()
    code = []
    for rel, a, b in places[:5]:
        if (rel, a, b) not in seen:
            seen.add((rel, a, b))
            code.append(f"--- {rel} (lines {max(1, a - CONTEXT)}-{b + CONTEXT})\n{_excerpt(repo, rel, a, b)}")
    owasp = ", ".join(str(x) for x in f.attrs.get("owasp") or [])  # type: ignore[union-attr]
    return (f"<claim id=\"{ref}\">\nTitle: {f.title}\nSeverity: {f.severity.value}\nCategories: {owasp} {' '.join(f.cwe)}\n"
            f"At: {f.evidence.file}:{f.evidence.start_line}-{f.evidence.end_line}\nWhy: {f.message}\nAttack: {f.attrs.get('attack') or ''}\n"
            f"Code:\n" + "\n".join(code) + "\n</claim>\n")  # fmt: skip


def batches(findings: list[Finding]) -> list[list[tuple[str, Finding]]]:
    refs = [(f"c{i + 1}", f) for i, f in enumerate(findings)]
    return [refs[i : i + BATCH] for i in range(0, len(refs), BATCH)]


def parse(text: str) -> dict[str, dict[str, Any]]:
    """Verdicts by claim id; a reply that is not the JSON asked for gives none (every claim then stays, unsure)."""
    fence = re.search(r"```(?:json)?\s*([\s\S]*?)```", text)
    for cand in (text, fence.group(1) if fence else "", text[text.find("{") : text.rfind("}") + 1]):
        try:
            v = json.loads(cand)
        except ValueError:
            continue
        if isinstance(v, dict) and isinstance(v.get("verdicts"), list):
            return {str(x.get("id")): x for x in v["verdicts"] if isinstance(x, dict) and x.get("id")}
    return {}


def apply(repo: Repo, f: Finding, verdict: dict[str, Any] | None) -> tuple[Finding, bool]:
    """(the finding with its refutation recorded, True when it was refuted with checked evidence)."""
    v = str((verdict or {}).get("verdict") or "").lower()
    reason = str((verdict or {}).get("reason") or "")[:600]
    counter = (verdict or {}).get("counter")
    checked = None
    if isinstance(counter, dict) and counter.get("quote"):
        rel = repo.rel(str(counter.get("file") or ""))
        try:
            line = int(counter.get("line") or 1)
        except (TypeError, ValueError):
            line = 1
        at = repo.find(rel, str(counter["quote"]), line) if rel else None
        checked = {"file": rel, "line": at[0], "quote": str(counter["quote"]).strip()[:600]} if rel and at else None
    if v == "refuted" and checked:
        return f.model_copy(update={"attrs": {**f.attrs, "refutation": {"verdict": "refuted", "reason": reason, "counter": checked}}}), True
    if v == "noise":
        if f.severity in (Severity.CRITICAL, Severity.HIGH):
            v, reason = "unsure", f"called noise, but kept because it is {f.severity.value}: {reason}"
        elif reason.strip():
            return f.model_copy(update={"attrs": {**f.attrs, "refutation": {"verdict": "noise", "reason": reason, "counter": checked}}}), True
        else:
            v, reason = "unsure", "called noise without a reason"
    if v == "refuted":
        v, reason = "unsure", f"refuted without a quote found in the code: {reason}"
    if v not in CONFIDENCE:
        v, reason = "unsure", reason or "the refuter gave no verdict"
    update: dict[str, Any] = {"confidence": CONFIDENCE[v], "attrs": {**f.attrs, "refutation": {"verdict": v, "reason": reason, "counter": checked}}}
    if v == "unsure":
        update["needs_verification"] = True
    sev = str((verdict or {}).get("severity") or "").lower()
    if v == "stands" and sev in {s.value for s in Severity} and sev != f.severity.value and sev != "info":
        update["severity"] = Severity(sev)
        update["attrs"]["severity_by_reviewer"] = f.severity.value
    return f.model_copy(update=update), False
