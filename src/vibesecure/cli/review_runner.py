"""The security review, run by the person's own Claude Code (decided 2026-11-14; plan in docs/decisions.md).

1. Code prepares the lead's starting files (l2/prepare.py): the index of files, the scanners' leads, and the files that
   hold a secret, which no agent may read.
2. The lead is one headless `claude -p` run in the scan's review folder, with the repository added as a readable folder
   (not as the project: its CLAUDE.md, settings and hooks are not loaded; neither are the person's own, `--setting-sources ""`).
   It plans and starts its two subagents (l2/prompts.py). Only the lead has web tools. Writes are allowed only inside the
   review folder (`Edit(./**)`, which also covers Write; checked on 2.1.323, a write to the repository and to the folder above
   were refused). No shell, no MCP server, no slash commands, no saved session. Only our two subagent types may be started.
   Beside it, code lists every site of a dangerous operation (l2/sinks.py) and site reviewers, separate read-only runs, give
   each one a verdict; code checks that every site has one, asks once more for the missing ones, and reports the rest as not
   reviewed. This gives the review its width; the lead's judgement gives it depth (chains, logic, stated rules).
3. Code checks every answer (l2/verify.py), then refuters, each a separate read-only run, try to prove the findings wrong
   (l2/refute.py).
4. Tokens are counted per lead turn and per subagent from Claude Code's own usage report, so the cost of each part shows.

There is no token cap or rate limit that cuts the review off (the user: the budget is met by how the review is built). The
time limits below only end a run that hangs. vibesecure makes no model call here: the agent is the person's, on their plan.
"""

from __future__ import annotations

import json
import re
import sys
import threading
import time
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

from vibesecure.cache.content_hash_cache import default_cache_dir
from vibesecure.cli import agent_runner
from vibesecure.l2 import owasp, prompts, refute, sinks, verify
from vibesecure.l2.prepare import REDACTED, prepare
from vibesecure.schema.finding import Finding

RESULT_FILE = "result.json"
LEAD_HANG_LIMIT = 3 * 3600.0  # seconds: only for a run that stopped making progress
REFUTER_HANG_LIMIT = SITE_HANG_LIMIT = 1800.0
PARALLEL_REFUTERS = PARALLEL_SITES = 4
SITES_FILE = "sites.json"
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


def refuter_args(repo: Path, denied: list[str], model: str = prompts.REFUTER_MODEL) -> tuple[str, ...]:
    """A read-only run (the refuters and the site reviewers): no web, no subagents, no writes; it answers in its reply."""
    deny = ("--disallowedTools", *_deny(repo, denied)) if denied else ()
    return (*BASE, "--model", model, "--tools", "Read,Grep,Glob", "--allowedTools", "Read,Grep,Glob", *deny, "--add-dir", str(repo))


def reply_json(text: str) -> dict[str, Any]:
    """The JSON object in an agent's reply (bare, or in a fence), or {} when there is none."""
    fence = re.search(r"```(?:json)?\s*([\s\S]*?)```", text)
    for cand in (text, fence.group(1) if fence else "", text[text.find("{") : text.rfind("}") + 1]):
        try:
            v = json.loads(cand)
        except ValueError:
            continue
        if isinstance(v, dict):
            return v
    return {}


class Usage:
    """Tokens per part of the review, each message counted once."""

    def __init__(self) -> None:
        self.lock = threading.Lock()  # the lead, the site reviewers and the refuters report from their own threads
        self.seen: set[str] = set()
        self.by_message: dict[str, dict[str, int]] = {}
        self.parts: dict[str, dict[str, Any]] = {}
        self.names: dict[str, dict[str, str]] = {}
        self.runs: dict[str, dict[str, Any]] = {}

    def add(self, run: str, u: dict[str, Any]) -> None:
        with self.lock:
            self._add(run, u)

    def _add(self, run: str, u: dict[str, Any]) -> None:
        for s in u.get("started") or []:
            if s.get("id"):
                self.names[str(s["id"])] = {"type": str(s.get("type") or ""), "task": str(s.get("task") or "")}
        key = f"{run}:{u.get('message')}"
        if not u.get("message"):
            return
        part = f"{run}:{u['parent']}" if u.get("parent") else run
        p = self.parts.setdefault(part, {"turns": 0, "model": u.get("model"), **{k: 0 for k in agent_runner.USAGE_KEYS}})
        # A message can arrive as several events; the first is a snapshot taken at its start (its output count is tiny), later
        # ones carry more. Count the message once, at the largest value seen for each kind of token.
        earlier = self.by_message.setdefault(key, {k: 0 for k in agent_runner.USAGE_KEYS})
        if key not in self.seen:
            self.seen.add(key)
            p["turns"] += 1
        for k in agent_runner.USAGE_KEYS:
            now = int(u.get(k) or 0)
            if now > earlier[k]:
                p[k] += now - earlier[k]
                earlier[k] = now

    def finish(self, run: str, outcome: dict[str, Any]) -> None:
        with self.lock:
            self._finish(run, outcome)

    def _finish(self, run: str, outcome: dict[str, Any]) -> None:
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
        # Claude Code's closing line per run is the reliable output count (subagents included). What the per-message counts
        # miss is shown as its own row, so the parts add up to the total instead of disagreeing with it.
        missing = sum(r["output_tokens"] for r in self.runs.values()) - total["output_tokens"]
        if missing > 0:
            rows.append({"part": "output not split by message", "task": "", "turns": 0, "model": None, **{k: 0 for k in agent_runner.USAGE_KEYS}, "output_tokens": missing})
            total["output_tokens"] += missing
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


def site_list(repo: Path, folder: Path, cache_dir: Path, code: verify.Repo) -> tuple[list[dict[str, Any]], str]:
    """The sites from our inventory rules, plus the extra sinks earlier reviews of this repository found (each only when
    its quote is still in the file)."""
    from vibesecure.l0.binaries import BinaryError, ensure_binary, load_pins

    try:
        binary = ensure_binary("opengrep", cache_dir, pins=load_pins())
    except (BinaryError, OSError) as exc:
        return [], f"no site list: opengrep is not available ({exc.__class__.__name__})"
    found, note = sinks.find(binary, repo, folder / "sites-work")
    for s in sinks.load_extra(cache_dir, repo):
        at = code.find(str(s["file"]), str(s["quote"]), int(s.get("line") or 1))
        if at:
            found.append({"cls": "extra", "file": str(s["file"]), "line": at[0], "code": " ".join(str(s["quote"]).split())[:200]})
    return found, note


def review_sites(sites: list[dict[str, Any]], repo: Path, folder: Path, code: verify.Repo, usage: Usage, run_args: tuple[str, ...],
                 exe: str | None) -> tuple[list[Finding], list[dict[str, str]], dict[str, Any], list[dict[str, Any]]]:  # fmt: skip
    """Every site gets a verdict from a site reviewer, or is reported as not reviewed after one more try.
    Returns (findings, rejected answers, verdicts by site id, checked extra sinks)."""
    verdicts: dict[str, dict[str, str]] = {}
    answers: list[tuple[str, Any]] = []
    extra: list[dict[str, Any]] = []
    lock = threading.Lock()

    def ask(cls: str, batch: list[dict[str, Any]]) -> None:
        what, _ = sinks.CLASSES[cls]
        listed = "".join(f"{s['id']} | {s['file']}:{s['line']} | {s['code']}\n" for s in batch)
        text = f"{prompts.SITE_REVIEWER}<sites kind=\"{cls}\">\nLook for: {what}\n{listed}</sites>\nThe repository folder: {repo}\n"
        out = reply_json(str(_run("sites", text, folder, run_args, SITE_HANG_LIMIT, usage, exe).get("final") or ""))
        ids = {s["id"] for s in batch}
        with lock:
            for v in out.get("sites") or []:
                if isinstance(v, dict) and v.get("id") in ids and v.get("verdict") in ("finding", "not_reachable", "not_a_sink"):
                    verdicts[str(v["id"])] = {"verdict": str(v["verdict"]), "reason": str(v.get("reason") or "")[:300]}
            answers.extend((cls, a) for a in out.get("findings") or [] if isinstance(a, dict))
            for o in out.get("other_sinks") or []:
                if isinstance(o, dict) and o.get("quote"):
                    rel = code.rel(str(o.get("file") or ""))
                    at = code.find(rel, str(o["quote"]), int(o.get("line") or 1)) if rel else None
                    if rel and at and not any(e["file"] == rel and e["line"] == at[0] for e in extra):  # several batches may report it
                        extra.append({"file": rel, "line": at[0], "quote": str(o["quote"]).strip()[:300], "why": str(o.get("why") or "")[:200]})

    for attempt in range(2):  # the second round asks again only for the sites still without a verdict
        todo = [s for s in sites if s.get("id", "") not in verdicts] if attempt else sites
        if not todo:
            break
        with ThreadPoolExecutor(max_workers=PARALLEL_SITES) as pool:
            list(pool.map(lambda b: ask(*b), sinks.batches(todo) if not attempt else _rebatch(todo)))
    found: list[Finding] = []
    rejected: list[dict[str, str]] = []
    for cls, raw in answers:
        try:
            f, why = verify.to_finding(code, verify.Answer.model_validate(raw))
        except ValueError as exc:
            rejected.append({"file": f"sites:{cls}", "reason": f"not a finding: {str(exc)[:200]}"})
            continue
        if f is None:
            rejected.append({"file": f"sites:{cls}", "title": str(raw.get("title") or "")[:160], "reason": why})
        else:
            found.append(f)
    return found, rejected, verdicts, extra


def _rebatch(todo: list[dict[str, Any]]) -> list[tuple[str, list[dict[str, Any]]]]:
    """The missing sites again, keeping their ids."""
    out: dict[str, list[dict[str, Any]]] = {}
    for s in todo:
        out.setdefault(s["cls"], []).append(s)
    return [(cls, items[i : i + 30]) for cls, items in out.items() for i in range(0, len(items), 30)]


def site_summary(sites: list[dict[str, Any]], verdicts: dict[str, Any], note: str) -> dict[str, Any]:
    by: dict[str, dict[str, int]] = {}
    missing = []
    for s in sites:
        row = by.setdefault(s["cls"], {"sites": 0, "finding": 0, "not_reachable": 0, "not_a_sink": 0, "not_reviewed": 0})
        row["sites"] += 1
        v = verdicts.get(s["id"], {}).get("verdict", "not_reviewed")
        row[v] += 1
        if v == "not_reviewed":
            missing.append(f"{s['file']}:{s['line']}")
    return {"total": len(sites), "by_class": by, "not_reviewed": missing[:200], "note": note}


def review(out_dir: Path, repo: Path, project_findings: list[Finding], all_findings: list[Finding],
           say: Callable[[str], None] = lambda s: print(s, file=sys.stderr, flush=True),
           exe: str | None = None, lead: tuple[str, ...] | None = None, refuter: tuple[str, ...] | None = None,
           cache_dir: Path | None = None, sites: list[dict[str, Any]] | None = None) -> dict[str, Any]:  # fmt: skip
    """Run the review and write review/result.json. Returns it. `exe`, `lead`, `refuter` and `sites` replace the program,
    its arguments and the site list, for tests only."""
    started = time.monotonic()
    repo = repo.resolve()
    cache_dir = cache_dir or default_cache_dir()
    folder, denied = prepare(out_dir, repo, project_findings, all_findings)
    code = verify.Repo(repo, denied, folder / REDACTED)
    usage = Usage()
    note = ""
    if sites is None:
        sites, note = site_list(repo, folder, cache_dir, code)
    sites = [{**s, "id": f"s{i + 1}"} for i, s in enumerate(sites)]
    (folder / SITES_FILE).write_text(json.dumps(sites, indent=1), encoding="utf-8")
    say(f"  review: Claude Code ({prompts.LEAD_MODEL}) plans and delegates; {len(sites)} site(s) of dangerous operations to check...")
    task = f"{prompts.LEAD}\nThe repository folder: {repo}\nYour working directory: {folder}\n"
    site_run = refuter or refuter_args(repo, denied, prompts.REVIEWER_MODEL)
    with ThreadPoolExecutor(max_workers=2) as pool:  # the lead and the site reviewers side by side
        lead_job = pool.submit(_run, "lead", task, folder, lead or lead_args(repo, denied), LEAD_HANG_LIMIT, usage, exe)
        site_job = pool.submit(review_sites, sites, repo, folder, code, usage, site_run, exe)
        done = lead_job.result()
        site_found, site_rejected, verdicts, extra = site_job.result()
    if "error" in done:
        say(f"  review: the lead stopped: {str(done['error'])[:200]}")
    if extra:
        sinks.save_extra(cache_dir, repo, extra)
    lead_found, rejected = verify.load(folder / prompts.FINDINGS, code)
    checked = verify.merge([*lead_found, *site_found])
    rejected = [*rejected, *site_rejected]
    summary = site_summary(sites, verdicts, note)
    (folder / "site-verdicts.json").write_text(json.dumps(verdicts, indent=1), encoding="utf-8")
    say(f"  review: {len(checked)} finding(s) passed the code check ({len(rejected)} thrown away); "
        f"{summary['total'] - len(summary['not_reviewed'])} of {summary['total']} sites have a verdict; refuting...")  # fmt: skip

    def one(batch: list[tuple[str, Finding]]) -> list[tuple[Finding, bool]]:
        text = prompts.REFUTER + "".join(refute.claim_text(code, ref, f) for ref, f in batch) + f"\nThe repository folder: {repo}\n"
        out = _run("refuter", text, folder, refuter or refuter_args(repo, denied), REFUTER_HANG_LIMIT, usage, exe)
        verdicts = refute.parse(str(out.get("final") or ""))
        return [refute.apply(code, f, verdicts.get(ref)) for ref, f in batch]

    with ThreadPoolExecutor(max_workers=PARALLEL_REFUTERS) as pool:
        judged = [x for chunk in pool.map(one, refute.batches(checked)) for x in chunk]
    kept = [f for f, gone in judged if not gone]
    dismissed = [f for f, gone in judged if gone]
    cov = coverage(folder, kept, summary)
    say(f"  review: checking {len(cov.get('unconfirmed') or [])} categories left to the lead's word...")
    cov, downgraded = check_coverage(cov, folder, repo, usage, exe, refuter, denied)
    result = {
        "status": "error" if "error" in done else "done", "error": str(done.get("error") or "")[:300],
        "models": {"lead": prompts.LEAD_MODEL, "reviewer": prompts.REVIEWER_MODEL, "collector": prompts.COLLECTOR_MODEL,
                   "refuter": prompts.REFUTER_MODEL, "coverage_checker": prompts.REFUTER_MODEL},
        "findings": [f.model_dump(mode="json") for f in kept], "dismissed": [f.model_dump(mode="json") for f in dismissed],
        "rejected": rejected, "coverage": cov, "coverage_downgraded": downgraded, "sites": summary, "extra_sinks": extra,
        "secret_files_blocked": len(denied),
        "usage": usage.report(), "seconds": round(time.monotonic() - started, 1),
    }  # fmt: skip
    (folder / RESULT_FILE).write_text(json.dumps(result, indent=1), encoding="utf-8")
    say(f"  review: {len(kept)} finding(s) stand, {len(dismissed)} refuted, {len(downgraded)} coverage claim(s) downgraded")
    return result


def coverage(folder: Path, kept: list[Finding], sites: dict[str, Any] | None = None) -> dict[str, Any]:
    """The lead's coverage table, with every category present: a category it did not mention is "not_reviewed", never
    clean, and a category with a finding that stands is "found" whatever the lead wrote. Where code listed sites for a
    category and some have no verdict, it is "not_reviewed", whatever the lead wrote. `unconfirmed` lists the categories
    left entirely to the lead's word (no finding, no sink rows) for the coverage checker to look at."""
    found = {str(i) for f in kept for i in (f.attrs.get("owasp") or [])}  # type: ignore[union-attr]
    try:
        raw = json.loads((folder / prompts.COVERAGE).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        raw = {}
    listed = raw.get("categories") if isinstance(raw, dict) else None
    given: dict[str, Any] = listed if isinstance(listed, dict) else {}
    cats, unconfirmed = {}, []
    for cid, name in owasp.ALL.items():
        entry = given.get(cid)
        item: dict[str, Any] = entry if isinstance(entry, dict) else {}
        status = str(item.get("status") or "")
        status = "found" if cid in found else ("checked" if status == "found" else status)  # "found" only with a finding that stands
        note = str(item.get("note") or "")[:300]
        rows = [r for cls, r in ((sites or {}).get("by_class") or {}).items() if cid in sinks.CLASSES.get(cls, ("", []))[1]]
        if rows and status != "found":
            left, total = sum(r["not_reviewed"] for r in rows), sum(r["sites"] for r in rows)
            # sites can only take a category down: a whole category (A01 is also missing auth and IDOR) is more than its sites
            status = "not_reviewed" if left else status
            note = f"{total - left} of {total} sites have a verdict" + (f"; {note}" if note else "")
        status = status if status in owasp.STATUSES else "not_reviewed"
        cats[cid] = {"name": name, "status": status, "note": note}
        if status in ("checked", "not_applicable") and not rows:  # nothing code-derived backs this one; only the lead's word does
            unconfirmed.append(cid)
    areas = lambda k: [str(x)[:200] for x in (raw.get(k) or [])][:50] if isinstance(raw, dict) and isinstance(raw.get(k), list) else []  # noqa: E731
    return {"categories": cats, "reviewed": areas("reviewed"), "not_reviewed": areas("not_reviewed"), "unconfirmed": unconfirmed}


def check_coverage(cov: dict[str, Any], folder: Path, repo: Path, usage: Usage, exe: str | None,
                   refuter: tuple[str, ...] | None, denied: list[str]) -> tuple[dict[str, Any], list[str]]:  # fmt: skip
    """For every category the lead's own word is the only thing backing (`unconfirmed`), ask a separate read-only run
    (the coverage checker, same model and tools as the refuter) whether the note is specific to this app or could have
    been written without looking. A "thin" verdict downgrades that category to not_reviewed — it is not a finding, so
    nothing is thrown away, but an unsupported "checked" or "not_applicable" is corrected to an honest "not_reviewed".
    Returns the (possibly corrected) coverage and the category ids it downgraded."""
    cats, ids = cov["categories"], cov.get("unconfirmed") or []
    if not ids:
        return cov, []
    claims = "\n".join(f"{cid} | {cats[cid]['status']} | {cats[cid]['note'] or '(no note)'}" for cid in ids)
    reviewed = "; ".join(cov.get("reviewed") or []) or "(none listed)"
    text = f"{prompts.COVERAGE_CHECKER}{claims}\n\nThe lead's \"reviewed\" areas: {reviewed}\nThe repository folder: {repo}\n"
    out = _run("coverage-checker", text, folder, refuter or refuter_args(repo, denied, prompts.REFUTER_MODEL), REFUTER_HANG_LIMIT, usage, exe)
    verdicts = refute.parse(str(out.get("final") or ""))
    downgraded = []
    for cid in ids:
        v = verdicts.get(cid) or {}
        if str(v.get("verdict") or "").lower() == "thin":
            reason = str(v.get("reason") or "")[:300]
            cats[cid] = {**cats[cid], "status": "not_reviewed", "note": f"checker: thin — {reason}" if reason else "checker: thin"}
            downgraded.append(cid)
    return cov, downgraded


def findings_of(result: dict[str, Any]) -> list[Finding]:
    return [Finding.model_validate(f) for f in result.get("findings") or []]
