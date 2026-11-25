"""Ship's agent run (step 5): the person's Claude Code on Sonnet 5.5 answers the checklist items only it can, refutes or
confirms each OSV hit for I1, and names concerns; code checks every answer before it counts.

Locked down like Evaluate's generator and the review's lead: the repository added as a readable folder (never as the
project), tools Read, Grep, Glob and Edit, writes only inside its working directory, no shell, no web, no subagents, no
MCP server, no slash commands, no saved session, files Gitleaks flagged denied. Code writes context.json; the agent writes
answers.json. An answer counts only when code finds every quote in the repository (l2/verify.Repo, the review's check);
anything that fails is dropped and listed with the reason, never guessed at.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from pydantic import BaseModel, ConfigDict, ValidationError

from vibesecure.cli import agent_runner
from vibesecure.cli.review_runner import BASE, Usage, reply_json
from vibesecure.improve import prompts
from vibesecure.improve.checklist import BY_ID, CHECKLIST
from vibesecure.l0.coverage import classify
from vibesecure.l2.verify import Repo as QuoteRepo
from vibesecure.schema.finding import Finding
from vibesecure.schema.ship import (
    AgentConcern,
    DependencyVerdict,
    How,
    HitVerdict,
    ItemResult,
    ItemState,
    Quote,
    Severity,
)

HANG_LIMIT = 3600.0
MAX_CONCERNS = 8
MAX_EXPLANATION = 1500  # characters
AGENT_ITEMS = tuple(i.id for i in CHECKLIST if How.AGENT in i.how and i.id != "I1")  # I1 is answered hit by hit


def agent_args(repo: Path, denied: list[str]) -> tuple[str, ...]:
    deny = ("--disallowedTools", *[f"Read({(repo / rel).resolve().as_posix()})" for rel in denied]) if denied else ()
    return (*BASE, "--model", prompts.MODEL, "--tools", "Read,Grep,Glob,Write,Edit",
            "--allowedTools", "Read,Grep,Glob,Edit(./**)", *deny, "--add-dir", str(repo))  # fmt: skip


def context(osv_hits: list[Finding], supabase: dict[str, Any], vercel: list[str], settled: list[ItemResult]) -> dict[str, Any]:
    """What the agent is told, built by code. Advisory summaries come from a scanner: they sit in a file the prompt calls
    data, never in the prompt itself."""
    items = [{"id": i.id, "must_hold": i.title, "note": i.note, "blocks": i.severity.value,
              **({"condition": i.block_if.value} if i.block_if else {})} for i in CHECKLIST if i.id in AGENT_ITEMS]  # fmt: skip
    hits = [{"finding": f.id, "package": f.attrs.get("package"), "version": f.attrs.get("version"),
             "ecosystem": f.attrs.get("ecosystem"), "advisory": f.title.split(": ")[-1],
             "severity": f.severity.value, "summary": f.message[:500]} for f in osv_hits]  # fmt: skip
    done = [{"item": r.item, "state": r.state.value, "reason": r.reason} for r in settled]
    return {"items": items, "osv_hits": hits, "supabase": supabase, "vercel": vercel, "settled_by_code": done}


# --- the agent's answer, loosely typed: code checks each part on its own, so one bad part never drops the rest ---------


class _Loose(BaseModel):
    model_config = ConfigDict(extra="ignore")


class _Quote(_Loose):
    file: str
    quote: str


class _Item(_Loose):
    item: str
    state: str
    reason: str = ""
    condition: bool | None = None
    quotes: list[_Quote] = []


class _Dep(_Loose):
    finding: str
    verdict: str
    reason: str = ""
    quotes: list[_Quote] = []


class _Concern(_Loose):
    title: str
    explanation: str = ""
    blocking: bool = False
    quotes: list[_Quote] = []


@dataclass
class Checked:
    items: list[ItemResult] = field(default_factory=list)
    dependencies: list[DependencyVerdict] = field(default_factory=list)
    concerns: list[AgentConcern] = field(default_factory=list)
    explanation: str = ""
    dropped: list[dict[str, str]] = field(default_factory=list)


def _quotes(repo: QuoteRepo, raw: list[_Quote], code_only: bool = False) -> tuple[list[Quote], str | None]:
    """The quotes as code found them (repository-relative), or the reason the first one failed."""
    out = []
    for q in raw:
        rel = repo.rel(q.file)
        if rel is None:
            return [], f"{q.file} is outside the repository, missing, or holds a secret"
        if code_only and classify(rel)[0] != "code":
            return [], f"{rel} is not a code file (a lockfile or manifest line does not show the package is used)"
        if repo.find(rel, q.quote, 0) is None:
            return [], f"the quote is not in {rel}"
        out.append(Quote(file=rel, quote=q.quote.strip()[:2000]))
    return out, None


def _blocks(item: str, failed: bool, condition: bool | None) -> bool:
    spec = BY_ID[item]
    if not failed:
        return False
    if spec.severity is Severity.BLOCKS_IF:
        return condition is not False  # an unstated condition errs toward blocking, never toward a false go
    return spec.severity is Severity.BLOCKS


def check(answers: dict[str, Any], repo: QuoteRepo, hit_ids: set[str]) -> Checked:
    out = Checked()
    seen: set[str] = set()
    for raw in answers.get("items") or []:
        try:
            a = _Item.model_validate(raw)
        except ValidationError:
            out.dropped.append({"part": "item", "reason": "not a valid item answer"})
            continue
        if a.item not in AGENT_ITEMS or a.item in seen:
            out.dropped.append({"part": f"item {a.item}", "reason": "not an item the agent answers, or answered twice"})
            continue
        if a.state not in ("passed", "failed", "not_applicable"):
            out.dropped.append({"part": f"item {a.item}", "reason": f"unknown state {a.state!r}"})
            continue
        quotes, why = _quotes(repo, a.quotes)
        if why is None and a.state != "not_applicable" and not quotes:
            why = "a passed or failed answer needs a quote"
        if why:
            out.dropped.append({"part": f"item {a.item}", "reason": why})
            continue
        seen.add(a.item)
        state = ItemState(a.state)
        out.items.append(ItemResult(item=a.item, state=state, blocks=_blocks(a.item, state is ItemState.FAILED, a.condition),
                                    by=How.AGENT, reason=a.reason.strip()[:500] or a.state, quotes=quotes[:10]))  # fmt: skip
    for raw in answers.get("dependencies") or []:
        try:
            d = _Dep.model_validate(raw)
        except ValidationError:
            out.dropped.append({"part": "dependency", "reason": "not a valid dependency answer"})
            continue
        if d.finding not in hit_ids or d.verdict not in ("refuted", "confirmed"):
            out.dropped.append({"part": f"dependency {d.finding[:12]}", "reason": "not one of the hits, or an unknown verdict"})
            continue
        quotes, why = _quotes(repo, d.quotes, code_only=d.verdict == "confirmed")
        if why is None and not quotes:
            why = "a verdict needs a quote"
        if why:
            out.dropped.append({"part": f"dependency {d.finding[:12]}", "reason": why})
            continue
        out.dependencies.append(DependencyVerdict(finding=d.finding, verdict=HitVerdict(d.verdict),
                                                  reason=d.reason.strip()[:500] or d.verdict, quotes=quotes[:10]))  # fmt: skip
    for raw in (answers.get("concerns") or [])[: MAX_CONCERNS * 2]:
        try:
            c = _Concern.model_validate(raw)
        except ValidationError:
            out.dropped.append({"part": "concern", "reason": "not a valid concern"})
            continue
        quotes, why = _quotes(repo, c.quotes)
        if why is None and not quotes:
            why = "a concern needs a quote"
        if why or not c.title.strip():
            out.dropped.append({"part": f"concern {c.title[:60]}", "reason": why or "no title"})
            continue
        if len(out.concerns) >= MAX_CONCERNS:
            out.dropped.append({"part": f"concern {c.title[:60]}", "reason": f"more than {MAX_CONCERNS} concerns"})
            continue
        cid = hashlib.sha256(json.dumps([c.title.strip(), [(q.file, q.quote) for q in quotes]]).encode()).hexdigest()[:12]
        out.concerns.append(AgentConcern(id=cid, title=c.title.strip()[:200], explanation=c.explanation.strip()[:1000] or c.title.strip(),
                                         quotes=quotes[:10], blocking=c.blocking))  # fmt: skip
    text = answers.get("explanation")
    out.explanation = text.strip()[:MAX_EXPLANATION] if isinstance(text, str) else ""
    return out


def _answers(folder: Path, reply: str) -> dict[str, Any]:
    try:
        data = json.loads((folder / prompts.ANSWERS).read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return reply_json(reply)  # an agent that answered in its reply instead of the file


def run(folder: Path, repo: Path, denied: list[str], redacted: Path | None, ctx: dict[str, Any],
        say: Callable[[str], None] = lambda s: None, exe: str | None = None,
        args: tuple[str, ...] | None = None) -> tuple[Checked, dict[str, Any], dict[str, Any]]:  # fmt: skip
    """Write the context, run the agent in `folder`, check its answers. Returns (checked, outcome, usage). `exe` and
    `args` replace the program, for tests only."""
    folder.mkdir(parents=True, exist_ok=True)
    (folder / prompts.ANSWERS).unlink(missing_ok=True)  # never check answers left by an earlier run
    (folder / prompts.CONTEXT).write_text(json.dumps(ctx, indent=1), encoding="utf-8")
    say(f"  ship: Claude Code ({prompts.MODEL}) is answering {len(ctx['items'])} checks and {len(ctx['osv_hits'])} advisories...")
    usage = Usage()
    outcome: dict[str, Any] = {}
    task = prompts.ship_task(str(repo), str(folder.resolve()))
    for event in agent_runner.run("claude-code", task, folder, timeout=HANG_LIMIT, exe=exe,
                                  args=args or agent_args(repo, denied), usage=True):  # fmt: skip
        if "usage" in event:
            usage.add("ship", event["usage"])
        elif "final" in event or "error" in event:
            outcome = event
    usage.finish("ship", outcome)
    quotes = QuoteRepo(repo, denied, redacted)
    checked = check(_answers(folder, str(outcome.get("final") or "")), quotes, {h["finding"] for h in ctx["osv_hits"]})
    return checked, outcome, usage.report()


def run_posture(folder: Path, repo: Path, denied: list[str], ctx: dict[str, Any], say: Callable[[str], None] = lambda s: None,
                exe: str | None = None, args: tuple[str, ...] | None = None) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any]]:  # fmt: skip
    """Posture's one agent run, locked down like Ship's: write the context, run the agent in `folder`, return its raw
    answers for code to check (roadmap.check), the outcome and the usage. `exe` and `args` are for tests only."""
    folder.mkdir(parents=True, exist_ok=True)
    (folder / prompts.ANSWERS).unlink(missing_ok=True)
    (folder / prompts.CONTEXT).write_text(json.dumps(ctx, indent=1), encoding="utf-8")
    say(f"  posture: Claude Code ({prompts.MODEL}) is ordering {len(ctx['roadmap'])} roadmap steps...")
    usage = Usage()
    outcome: dict[str, Any] = {}
    task = prompts.posture_task(str(repo), str(folder.resolve()))
    for event in agent_runner.run("claude-code", task, folder, timeout=HANG_LIMIT, exe=exe,
                                  args=args or agent_args(repo, denied), usage=True):  # fmt: skip
        if "usage" in event:
            usage.add("posture", event["usage"])
        elif "final" in event or "error" in event:
            outcome = event
    usage.finish("posture", outcome)
    return _answers(folder, str(outcome.get("final") or "")), outcome, usage.report()
