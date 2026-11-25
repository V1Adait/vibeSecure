"""Generate a project's Evaluate test cases with the person's own Claude Code, then keep only what code can check.

1. Code writes the routes the scan found (routes.json) into `<scan folder>/evaluate/`, the generator's working directory.
2. One headless `claude -p` run on Sonnet 5.5, locked down like the review's lead: the repository added as a readable
   folder (never as the project, so its CLAUDE.md, settings and hooks do not load; neither do the person's own), tools
   Read, Grep, Glob and Edit, writes allowed only inside the working directory (`Edit(./**)`), no shell, no web, no
   subagents, no MCP server, no slash commands, no saved session; files Gitleaks flagged are denied to it.
3. It writes proposal.json; code checks every endpoint and case (evaluate/check.py) and writes cases.json (the kept set,
   endpoints unconfirmed) and dropped.json (everything thrown away, with the reason).

vibesecure makes no model call here: the agent is the person's, on their plan. The time limit only ends a run that hangs.
"""

from __future__ import annotations

import json
import sys
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

from vibesecure.cli import agent_runner
from vibesecure.cli.review_runner import BASE, Usage, reply_json
from vibesecure.evaluate import prompts
from vibesecure.evaluate.check import check_proposal, scan_routes
from vibesecure.schema.attack import RouteMap
from vibesecure.l2.prepare import REDACTED, secret_files
from vibesecure.l2.verify import Repo
from vibesecure.schema.evaluate import EvalCaseSet
from vibesecure.schema.finding import Finding

FOLDER = "evaluate"
CASES = "cases.json"
DROPPED = "dropped.json"
RESULT = "generate.json"
HANG_LIMIT = 3600.0


def generator_args(repo: Path, denied: list[str]) -> tuple[str, ...]:
    deny = ("--disallowedTools", *[f"Read({(repo / rel).resolve().as_posix()})" for rel in denied]) if denied else ()
    return (*BASE, "--model", prompts.GENERATOR_MODEL, "--tools", "Read,Grep,Glob,Write,Edit",
            "--allowedTools", "Read,Grep,Glob,Edit(./**)", *deny, "--add-dir", str(repo))  # fmt: skip


def _scan(out_dir: Path) -> dict[str, Any]:
    return dict(json.loads((out_dir / ".cache" / "scan.json").read_text(encoding="utf-8")))


def _denied(out_dir: Path) -> list[str]:
    """The files that hold a secret, from the scan's report (shown and hidden findings alike)."""
    try:
        rep = json.loads((out_dir / "report.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return []
    raw = [*(rep.get("findings") or []), *((rep.get("hidden_findings") or {}).get("findings") or [])]
    found = []
    for f in raw:
        try:
            found.append(Finding.model_validate(f))
        except ValueError:
            continue
    return secret_files(found)


def _proposal(folder: Path, reply: str) -> dict[str, Any]:
    try:
        data = json.loads((folder / prompts.PROPOSAL).read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return reply_json(reply)  # a generator that answered in its reply instead of the file


def route_list(routes: list[tuple[str, str]], rmap: RouteMap | None) -> list[dict[str, Any]]:
    """The routes for the generator to choose from, each with its AI kind, whether it streams and the request fields that
    reach a prompt when the classification has it ("unclassified" when it could not settle one)."""
    by = {(r.method, r.path): r for r in rmap.routes} if rmap is not None else {}
    open_ = {u for u in rmap.unclassified} if rmap is not None else set()
    out: list[dict[str, Any]] = []
    for m, p in routes:
        r = by.get((m.upper(), p)) or next((x for x in by.values() if x.path == p), None)
        entry: dict[str, Any] = {"method": m, "path": p}
        if r is not None:
            entry |= {"kind": r.kind.value, **({"streams": True} if r.streams else {}), **({"fields": [f.name for f in r.fields]} if r.fields else {})}
        elif rmap is not None and (f"{m.upper()} {p}" in open_ or any(u.endswith(" " + p) for u in open_)):
            entry["kind"] = "unclassified"
        out.append(entry)
    return out


def generate(out_dir: Path, say: Callable[[str], None] = lambda s: print(s, file=sys.stderr, flush=True),
             exe: str | None = None, args: tuple[str, ...] | None = None) -> dict[str, Any]:  # fmt: skip
    """Generate, check and save the cases for the scan in `out_dir`. Returns the summary also written to generate.json.
    `exe` and `args` replace the program, for tests only."""
    started = time.monotonic()
    scan = _scan(out_dir)
    repo = Path(str(scan["root"])).resolve()
    folder = out_dir / FOLDER
    folder.mkdir(parents=True, exist_ok=True)
    (folder / prompts.PROPOSAL).unlink(missing_ok=True)  # never check a proposal left by an earlier run
    routes = scan_routes(scan)
    # the scan's AI-route classification (2026-11-25): run on demand in a real run; a test's stand-in agent only reads one
    from vibesecure.attack import routes as ai_routes

    rmap = ai_routes.current(out_dir) if exe is not None else ai_routes.ensure(out_dir, say=say)
    (folder / prompts.ROUTES).write_text(json.dumps(route_list(routes, rmap), indent=1), encoding="utf-8")
    denied = _denied(out_dir)
    redacted = out_dir / "review" / REDACTED
    code = Repo(repo, denied, redacted if redacted.is_dir() else None)

    say(f"  evaluate: Claude Code ({prompts.GENERATOR_MODEL}) is writing test cases from what {repo.name} states...")
    usage = Usage()
    outcome: dict[str, Any] = {}
    task = prompts.generator_task(str(repo), str(folder.resolve()))
    for event in agent_runner.run("claude-code", task, folder, timeout=HANG_LIMIT, exe=exe, args=args or generator_args(repo, denied), usage=True):
        if "usage" in event:
            usage.add("generator", event["usage"])
        elif "final" in event or "error" in event:
            outcome = event
    usage.finish("generator", outcome)

    prop = _proposal(folder, str(outcome.get("final") or ""))
    raw_eps = prop.get("endpoints") if isinstance(prop.get("endpoints"), list) else []
    raw_cases = prop.get("cases") if isinstance(prop.get("cases"), list) else []
    endpoints, cases, dropped = check_proposal(raw_eps or [], raw_cases or [], code, routes)
    kept = EvalCaseSet(project=repo.name, endpoints=endpoints, cases=cases)
    (folder / CASES).write_text(kept.model_dump_json(indent=1), encoding="utf-8")
    (folder / DROPPED).write_text(json.dumps(dropped, indent=1), encoding="utf-8")
    result = {
        "status": "error" if "error" in outcome else "done", "error": str(outcome.get("error") or "")[:300],
        "model": prompts.GENERATOR_MODEL, "features": len(endpoints), "cases": len(cases), "dropped": len(dropped),
        "secret_files_blocked": len(denied), "usage": usage.report(), "seconds": round(time.monotonic() - started, 1),
    }  # fmt: skip
    (folder / RESULT).write_text(json.dumps(result, indent=1), encoding="utf-8")
    say(f"  evaluate: {len(cases)} case(s) for {len(endpoints)} feature(s) kept, {len(dropped)} thrown away by the code check")
    return result
