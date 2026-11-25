"""Posture's incident runbook (docs/decisions.md, 2026-11-25): which keys to rotate and how to switch each AI feature off.

Code writes what it can find: the keys Gitleaks found (Ship's saved list, with the provider's rotation page), the
secret-looking env variable names the code reads or the env files declare (names only, never a value), and Ship's A11
answer on the kill switch. The same Sonnet 5.5 run adds, for each AI feature, how to switch it off (or that nothing
can), and which service each key belongs to, each with quotes code finds. It cannot remove or change code's entries.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from pydantic import BaseModel, ConfigDict, ValidationError

from vibesecure.improve import code_checks as cc
from vibesecure.l2.verify import Repo as QuoteRepo
from vibesecure.schema.finding import Finding
from vibesecure.schema.posture import AIBOM, AIKind, Runbook, RunbookKey, RunbookSwitch
from vibesecure.schema.ship import Quote

MAX_SWITCHES = 40
_READ = re.compile(
    r"""(?:process\.env|import\.meta\.env)\.([A-Z][A-Z0-9_]{2,})|(?:process\.env|os\.environ)\[\s*["']([A-Z][A-Z0-9_]{2,})["']\s*\]"""
    r"""|(?:os\.getenv|os\.environ\.get|Deno\.env\.get|\benv)\(\s*["']([A-Z][A-Z0-9_]{2,})["']"""
)
_DECLARED = re.compile(r"(?m)^\s*(?:export\s+)?([A-Z][A-Z0-9_]{2,})\s*=")


def _secretish(name: str) -> bool:
    bare = re.sub(rf"^{cc.PUBLIC_PREFIX}", "", name)
    return bool(cc._SECRETISH.search(bare)) and not cc._PUBLIC_OK.search(bare)


def env_keys(repo: cc.Repo) -> list[RunbookKey]:
    """Secret-looking env variable names: where the code reads them (the read expression is quoted, never a value), or
    else where an env file declares them (the name alone)."""
    seen: dict[str, RunbookKey] = {}
    for rel in repo.code():
        text = repo.text(rel)
        if "env" not in text:
            continue
        for m in _READ.finditer(text):
            name = next(g for g in m.groups() if g)
            if not _secretish(name):
                continue
            q = Quote(file=rel, quote=m.group(0))
            k = seen.get(name)
            if k is None:
                seen[name] = RunbookKey(name=name, source="env", file=rel, used_in=[q])
            elif len(k.used_in) < 10 and all(u.file != rel for u in k.used_in):
                seen[name] = k.model_copy(update={"used_in": [*k.used_in, q]})
    for rel in repo.own():
        if cc.is_env_file(rel):
            for m in _DECLARED.finditer(repo.text(rel)):
                if _secretish(m.group(1)) and m.group(1) not in seen:
                    seen[m.group(1)] = RunbookKey(name=m.group(1), source="env", file=rel)
    return sorted(seen.values(), key=lambda k: k.name)


def gitleaks_keys(findings: list[Finding]) -> list[RunbookKey]:
    out = []
    for f in findings:
        rule = f.check_id.removeprefix("gitleaks.")
        out.append(RunbookKey(name=f"{rule} ({f.id[:12]})", source="gitleaks", file=f.evidence.file,
                              in_history=bool(f.attrs.get("in_history")), rotate_at=cc.ROTATE.get(rule)))  # fmt: skip
    return out


def from_code(repo: cc.Repo, leaks: list[Finding], ship_items: dict[str, dict[str, Any]] | None) -> Runbook:
    a11 = (ship_items or {}).get("A11")
    kill = {"state": str(a11.get("state")), "reason": str(a11.get("reason") or "")} if a11 else None
    switches = []
    if a11 and a11.get("state") == "passed":
        quotes = [Quote.model_validate(q) for q in a11.get("quotes") or []]
        switches.append(RunbookSwitch(feature="every AI feature", how=str(a11.get("reason") or "Ship found a kill switch"),
                                      exists=True, by="code", quotes=quotes))  # fmt: skip
    return Runbook(keys=[*gitleaks_keys(leaks), *env_keys(repo)], switches=switches, kill_switch=kill)


def leaks_from_ship(ship_folder: Path | None) -> list[Finding]:
    """The Gitleaks findings Ship saved with its run (keys.json: redacted by Gitleaks, no key)."""
    if ship_folder is None:
        return []
    try:
        raw = json.loads((ship_folder / "keys.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return []
    out = []
    for f in raw if isinstance(raw, list) else []:
        try:
            out.append(Finding.model_validate(f))
        except ValueError:
            continue
    return out


def context(book: Runbook, bom: AIBOM) -> dict[str, Any]:
    features = [{"kind": c.kind.value, "name": c.name} for c in bom.components
                if c.kind in (AIKind.MODEL, AIKind.TOOL, AIKind.AGENT, AIKind.MCP_SERVER)]  # fmt: skip
    return {"keys": [k.name for k in book.keys if k.source == "env"], "ai_features": features[:60],
            "kill_switch_by_ship": book.kill_switch}  # fmt: skip


# --- the agent's additions ------------------------------------------------------------------------------------------


class _Loose(BaseModel):
    model_config = ConfigDict(extra="ignore")


class _Quote(_Loose):
    file: str
    quote: str


class _Switch(_Loose):
    feature: str
    how: str
    exists: bool = True
    quotes: list[_Quote] = []


class _Key(_Loose):
    name: str
    service: str = ""
    quotes: list[_Quote] = []


def _checked(repo: QuoteRepo, raw: list[_Quote]) -> tuple[list[Quote], str | None]:
    out = []
    for q in raw[:5]:
        rel = repo.rel(q.file)
        if rel is None or repo.find(rel, q.quote, 0) is None:
            return [], f"the quote is not in {q.file}"
        out.append(Quote(file=rel, quote=q.quote.strip()[:1000]))
    return (out, None) if out else ([], "it needs a quote of the code")


def check(raw: Any, book: Runbook, repo: QuoteRepo) -> Runbook:
    """Code's runbook plus the agent's switches and key services that code could check. A key's service counts only
    for a key code already listed, with a quote that names the key."""
    data = raw if isinstance(raw, dict) else {}
    dropped: list[dict[str, str]] = []
    switches = list(book.switches)
    for item in (data.get("switches") or [])[: MAX_SWITCHES * 2] if isinstance(data.get("switches"), list) else []:
        try:
            s = _Switch.model_validate(item)
        except ValidationError:
            dropped.append({"part": "runbook switch", "reason": "not a valid switch"})
            continue
        quotes, why = _checked(repo, s.quotes)
        if why or not s.feature.strip() or not s.how.strip():
            dropped.append({"part": f"switch for {s.feature[:60]}", "reason": why or "no feature or no instructions"})
            continue
        if len(switches) >= MAX_SWITCHES:
            dropped.append({"part": f"switch for {s.feature[:60]}", "reason": f"more than {MAX_SWITCHES} switches"})
            continue
        switches.append(RunbookSwitch(feature=s.feature.strip()[:200], how=s.how.strip()[:600], exists=s.exists, by="agent", quotes=quotes))
    keys = {k.name: k for k in book.keys}
    for item in data.get("keys") or [] if isinstance(data.get("keys"), list) else []:
        try:
            k = _Key.model_validate(item)
        except ValidationError:
            dropped.append({"part": "runbook key", "reason": "not a valid key"})
            continue
        have = keys.get(k.name.strip())
        quotes, why = _checked(repo, k.quotes)
        if have is None or have.source != "env":
            why = "not a key code listed"
        elif not why and not any(have.name in q.quote for q in quotes):
            why = "the quote does not name the key"
        if why:
            dropped.append({"part": f"key {k.name[:60]}", "reason": why})
            continue
        assert have is not None
        known = {(u.file, u.quote) for u in have.used_in}
        extra = [q for q in quotes if (q.file, q.quote) not in known]
        keys[have.name] = have.model_copy(update={"service": have.service or k.service.strip()[:100], "used_in": [*have.used_in, *extra][:10]})
    return Runbook(keys=list(keys.values()), switches=switches, kill_switch=book.kill_switch, dropped=[*book.dropped, *dropped])
