"""The security review, run by the person's own Claude Code (decided 2026-11-14; plan in docs/decisions.md).

1. Code prepares the lead's starting files (l2/prepare.py): the index of files, the scanners' leads, and the files that
   hold a secret, which no agent may read.
2. The lead is one headless `claude -p` run in the scan's review folder, with the repository added as a readable folder
   (not as the project: its CLAUDE.md, settings and hooks are not loaded; neither are the person's own, `--setting-sources ""`).
   It plans and starts its two subagents (l2/prompts.py). Only the lead has web tools. Writes are allowed only inside the
   review folder (`Edit(./**)`, which also covers Write; checked on 2.1.323, a write to the repository and to the folder above
   were refused). No shell, no MCP server, no slash commands, no saved session. Only our two subagent types may be started.
3. Code checks every answer (l2/verify.py), then refuters, each a separate read-only run, try to prove the findings wrong
   (l2/refute.py).
4. Tokens are counted per lead turn and per subagent from Claude Code's own usage report, so the cost of each part shows.

There is no token cap or rate limit that cuts the review off (the user: the budget is met by how the review is built). The
time limits below only end a run that hangs. vibesecure makes no model call here: the agent is the person's, on their plan.
"""

from __future__ import annotations

import json
import sys
import time
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

from vibesecure.cli import agent_runner
from vibesecure.l2 import owasp, prompts, refute, verify
from vibesecure.l2.prepare import REDACTED, prepare
from vibesecure.schema.finding import Finding

RESULT_FILE = "result.json"
LEAD_HANG_LIMIT = 3 * 3600.0  # seconds: only for a run that stopped making progress
REFUTER_HANG_LIMIT = 1800.0
PARALLEL_REFUTERS = 4
BASE = ("-p", "--output-format", "stream-json", "--verbose", "--permission-mode", "dontAsk", "--setting-sources", "",
        "--strict-mcp-config", "--disable-slash-commands", "--no-session-persistence")  # fmt: skip


def _deny(repo: Path, denied: list[str]) -> list[str]:
    return [f"Read({(repo / rel).resolve().as_posix()})" for rel in denied]


def lead_args(repo: Path, denied: list[str]) -> tuple[str, ...]:
    tools = "Agent,Read,Grep,Glob,Write,Edit,WebFetch,WebSearch"
    allowed = f"Agent({prompts.REVIEWER}),Agent({prompts.COLLECTOR}),Read,Grep,Glob,WebFetch,WebSearch,Edit(./**)"
    deny = ("--disallowedTools", *_deny(repo, denied)) if denied else ()
    return (*BASE, "--model", prompts.LEAD_MODEL, "--tools", tools, "--allowedTools", allowed, *deny,
            "--agents", json.dumps(prompts.agents()), "--add-dir", str(repo))  # fmt: skip


def refuter_args(repo: Path, denied: list[str]) -> tuple[str, ...]:
    deny = ("--disallowedTools", *_deny(repo, denied)) if denied else ()
    return (*BASE, "--model", prompts.REFUTER_MODEL, "--tools", "Read,Grep,Glob", "--allowedTools", "Read,Grep,Glob", *deny, "--add-dir", str(repo))


class Usage:
    """Tokens per part of the review, each message counted once."""

    def __init__(self) -> None:
        self.seen: set[str] = set()
        self.parts: dict[str, dict[str, Any]] = {}
        self.names: dict[str, dict[str, str]] = {}
        self.runs: dict[str, dict[str, Any]] = {}

    def add(self, run: str, u: dict[str, Any]) -> None:
        for s in u.get("started") or []:
            if s.get("id"):
                self.names[str(s["id"])] = {"type": str(s.get("type") or ""), "task": str(s.get("task") or "")}
        key = f"{run}:{u.get('message')}"
        if not u.get("message") or key in self.seen:
            return
        self.seen.add(key)
        part = f"{run}:{u['parent']}" if u.get("parent") else run
        p = self.parts.setdefault(part, {"turns": 0, "model": u.get("model"), **{k: 0 for k in agent_runner.USAGE_KEYS}})
        p["turns"] += 1
        for k in agent_runner.USAGE_KEYS:
            p[k] += int(u.get(k) or 0)

    def finish(self, run: str, outcome: dict[str, Any]) -> None:
        """A run's own totals from its last line: the cost and turns Claude Code reports, subagents included. The
        per-message counts above show where tokens went; their output counts are taken early in each message and run
        low, so the cost comes from here."""
        r = self.runs.setdefault(run, {"runs": 0, "cost_usd": 0.0, "turns": 0, "output_tokens": 0})
        r["runs"] += 1
        r["cost_usd"] = round(r["cost_usd"] + float(outcome.get("cost_usd") or 0), 4)
        r["turns"] += int(outcome.get("turns") or 0)
        r["output_tokens"] += int(outcome.get("output_tokens") or 0)

    def report(self) -> dict[str, Any]:
        rows = []
        for part, p in self.parts.items():
            run, _, parent = part.partition(":")
            who = self.names.get(parent, {"type": "subagent", "task": ""}) if parent else {"type": run, "task": ""}
            rows.append({"part": who["type"], "task": who["task"], **p})
        total = {k: sum(r[k] for r in rows) for k in ("turns", *agent_runner.USAGE_KEYS)}
        cost = round(sum(r["cost_usd"] for r in self.runs.values()), 4)
        return {"parts": rows, "total": total, "runs": self.runs, "cost_usd": cost}


def _run(name: str, prompt: str, cwd: Path, args: tuple[str, ...], timeout: float, usage: Usage, exe: str | None) -> dict[str, Any]:
    outcome: dict[str, Any] = {}
    for event in agent_runner.run("claude-code", prompt, cwd, timeout=timeout, exe=exe, args=args, usage=True):
        if "usage" in event:
            usage.add(name, event["usage"])
        elif "final" in event or "error" in event:
            outcome = event
    usage.finish(name, outcome)
    return outcome


def review(out_dir: Path, repo: Path, project_findings: list[Finding], all_findings: list[Finding],
           say: Callable[[str], None] = lambda s: print(s, file=sys.stderr, flush=True),
           exe: str | None = None, lead: tuple[str, ...] | None = None, refuter: tuple[str, ...] | None = None) -> dict[str, Any]:  # fmt: skip
    """Run the review and write review/result.json. Returns it. `exe`, `lead` and `refuter` replace the program and its
    arguments, for tests only."""
    started = time.monotonic()
    repo = repo.resolve()
    folder, denied = prepare(out_dir, repo, project_findings, all_findings)
    usage = Usage()
    say(f"  review: Claude Code ({prompts.LEAD_MODEL}) plans and delegates...")
    task = f"{prompts.LEAD}\nThe repository folder: {repo}\nYour working directory: {folder}\n"
    done = _run("lead", task, folder, lead or lead_args(repo, denied), LEAD_HANG_LIMIT, usage, exe)
    if "error" in done:
        say(f"  review: the lead stopped: {str(done['error'])[:200]}")
    code = verify.Repo(repo, denied, folder / REDACTED)
    checked, rejected = verify.load(folder / prompts.FINDINGS, code)
    say(f"  review: {len(checked)} finding(s) passed the code check ({len(rejected)} thrown away); refuting...")

    def one(batch: list[tuple[str, Finding]]) -> list[tuple[Finding, bool]]:
        text = prompts.REFUTER + "".join(refute.claim_text(code, ref, f) for ref, f in batch) + f"\nThe repository folder: {repo}\n"
        out = _run("refuter", text, folder, refuter or refuter_args(repo, denied), REFUTER_HANG_LIMIT, usage, exe)
        verdicts = refute.parse(str(out.get("final") or ""))
        return [refute.apply(code, f, verdicts.get(ref)) for ref, f in batch]

    with ThreadPoolExecutor(max_workers=PARALLEL_REFUTERS) as pool:
        judged = [x for chunk in pool.map(one, refute.batches(checked)) for x in chunk]
    kept = [f for f, gone in judged if not gone]
    dismissed = [f for f, gone in judged if gone]
    result = {
        "status": "error" if "error" in done else "done", "error": str(done.get("error") or "")[:300],
        "models": {"lead": prompts.LEAD_MODEL, "reviewer": prompts.REVIEWER_MODEL, "collector": prompts.COLLECTOR_MODEL, "refuter": prompts.REFUTER_MODEL},
        "findings": [f.model_dump(mode="json") for f in kept], "dismissed": [f.model_dump(mode="json") for f in dismissed],
        "rejected": rejected, "coverage": coverage(folder, kept), "secret_files_blocked": len(denied),
        "usage": usage.report(), "seconds": round(time.monotonic() - started, 1),
    }  # fmt: skip
    (folder / RESULT_FILE).write_text(json.dumps(result, indent=1), encoding="utf-8")
    say(f"  review: {len(kept)} finding(s) stand, {len(dismissed)} refuted")
    return result


def coverage(folder: Path, kept: list[Finding]) -> dict[str, Any]:
    """The lead's coverage table, with every category present: a category it did not mention is "not_reviewed", never
    clean, and a category with a finding that stands is "found" whatever the lead wrote."""
    found = {str(i) for f in kept for i in (f.attrs.get("owasp") or [])}  # type: ignore[union-attr]
    try:
        raw = json.loads((folder / prompts.COVERAGE).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        raw = {}
    listed = raw.get("categories") if isinstance(raw, dict) else None
    given: dict[str, Any] = listed if isinstance(listed, dict) else {}
    cats = {}
    for cid, name in owasp.ALL.items():
        entry = given.get(cid)
        item: dict[str, Any] = entry if isinstance(entry, dict) else {}
        status = str(item.get("status") or "")
        status = "found" if cid in found else ("checked" if status == "found" else status)  # "found" only with a finding that stands
        cats[cid] = {"name": name, "status": status if status in owasp.STATUSES else "not_reviewed", "note": str(item.get("note") or "")[:300]}
    areas = lambda k: [str(x)[:200] for x in (raw.get(k) or [])][:50] if isinstance(raw, dict) and isinstance(raw.get(k), list) else []  # noqa: E731
    return {"categories": cats, "reviewed": areas("reviewed"), "not_reviewed": areas("not_reviewed")}


def findings_of(result: dict[str, Any]) -> list[Finding]:
    return [Finding.model_validate(f) for f in result.get("findings") or []]
