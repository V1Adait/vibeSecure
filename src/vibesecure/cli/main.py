"""CLI entry point. Every front door wraps this engine; no logic lives only in a front door."""

import argparse
import json
import sys
import webbrowser
from collections.abc import Sequence
from pathlib import Path
from time import perf_counter
from typing import Any

from vibesecure.cache import snapshot
from vibesecure.cache.content_hash_cache import default_cache_dir
from vibesecure.cli import chat_context, chats, memory
from vibesecure.cli.runs import record_run
from vibesecure.l0.binaries import Fetcher, download
from vibesecure.l0.coverage import list_files
from vibesecure.l0.scan import SCAN_TOOLS, L0Result, run_l0
from vibesecure.l0.scope import split_scope
from vibesecure.l0.types import RAN
from vibesecure.report.html import HTML_FILE, PAGE_MARK, PAGE_MARK_NAME
from vibesecure.report.json_report import REPORT_FILE, write_outputs, write_page
from vibesecure.report.terminal import format_verdict
from vibesecure.report.verdict import combined_verdict, review_findings
from vibesecure.schema.finding import SEVERITY_RANK

EXIT_CLEAN, EXIT_FINDINGS, EXIT_USAGE, EXIT_INCOMPLETE = 0, 1, 2, 3


def print_summary(result: L0Result) -> None:
    print(f"\nCode scanners (L0): {result.verdict()}\n")
    print("Tools:")
    for run in result.runs:
        mark = "ok " if run.status in RAN else "!! "
        version = f" {run.version}" if run.version else ""
        detail = f" - {run.detail}" if run.detail else ""
        print(f"  {mark}{run.tool}{version}: {run.status.value}{detail}")
        for warning in run.warnings:
            print(f"       note: {warning}")
    gaps = result.coverage.gap_files
    if gaps:
        print(f"\nNot analysed by a code scanner ({len(gaps)} file(s)):")
        for gap in gaps[:10]:
            print(f"  {gap.path}: {gap.gaps[0]}")
        if len(gaps) > 10:
            print(f"  ... and {len(gaps) - 10} more")
    shown = result.project_findings
    print(f"\nFindings in project code ({len(shown)}):")
    for f in sorted(shown, key=lambda f: (-SEVERITY_RANK[f.severity], f.evidence.file, f.id))[:60]:
        tools = ", ".join(sorted({s.tool for s in f.sources}))
        print(f"  [{f.severity.value:<8}] {f.evidence.file}:{f.evidence.start_line}  {f.title}  ({tools})")
    if len(shown) > 60:
        print(f"  ... and {len(shown) - 60} more (report.json has all of them)")
    if result.vendored_findings:
        print(f"\n{len(result.vendored_findings)} more finding(s) are inside vendored/dependency folders (node_modules, .venv, dist, ...); stored with attrs.vendored=true.")


def exit_code(l0_complete: bool, l0_findings: int) -> int:
    """Findings win; otherwise a scan where any scanner did not run is never reported clean."""
    if l0_findings:
        return EXIT_FINDINGS
    return EXIT_INCOMPLETE if not l0_complete else EXIT_CLEAN


def scan(target: Path, out_dir: Path, cache_dir: Path | None = None, fetch: Fetcher = download, rules_dir: Path | None = None, draw_map: bool = True,
         review: bool = True) -> int:  # fmt: skip
    """The code scanners and then the security review (cli/review_runner.py), beside the map (cli/map_runner.py), both run by
    the user's own Claude Code. Without Claude Code, or with `draw_map` off, the map's first task is left for the user's
    agent (`vibesecure map step`); there is no code-only map (plan step 9, 2026-11-14). The review needs the scanners'
    results (their leads, and the files that hold a secret, which no agent may read), so it starts when they finish."""
    from concurrent.futures import ThreadPoolExecutor

    from vibesecure.cli import agent_runner, map_runner, review_runner
    from vibesecure.l1.fpscan.pipeline import start as map_start

    target = target.resolve()
    out_dir = out_dir.resolve()
    if not target.is_dir():
        print(f"error: {target} is not a directory", file=sys.stderr)
        return EXIT_USAGE
    if out_dir == target or target in out_dir.parents:
        print("error: the output directory must be outside the scanned repo", file=sys.stderr)
        return EXIT_USAGE
    out_dir.mkdir(parents=True, exist_ok=True)
    cache_dir = cache_dir or default_cache_dir()
    files = list_files(target)
    snapshot.record(out_dir, target)  # what code this scan read, so later phases can tell when it is out of date
    # the map's first task first (seconds), so the agent can start on it while the scanners run
    print(f"Scanning {len(files)} files: the map's first task, then the code scanners...", file=sys.stderr, flush=True)
    headless = draw_map and agent_runner.available("claude-code")
    reviewing = review and agent_runner.available("claude-code")
    task = map_start(str(target), str(out_dir), headless=headless)
    _drop_old_page(out_dir)
    (out_dir / "map-task.json").write_text(json.dumps(task, indent=1), encoding="utf-8")
    started = perf_counter()

    def scanners_then_review() -> tuple[L0Result, float, dict[str, Any] | None]:
        result = run_l0(target, out_dir / "l0", cache_dir, rules_dir=rules_dir, fetch=fetch, only=SCAN_TOOLS)
        seconds = perf_counter() - started
        # One definition of "in scope" (l0/scope.py): findings about the docs site are kept, tagged, and counted apart.
        kept, hidden = split_scope(result.findings, {})
        result = result.model_copy(update={"findings": [*kept, *hidden]})
        done = review_runner.review(out_dir, target, result.project_findings, result.findings) if reviewing else None
        return result, seconds, done

    with ThreadPoolExecutor(max_workers=1) as pool:  # the scanners (then the review) and the map side by side
        work = pool.submit(scanners_then_review)
        drawn = map_runner.draw(out_dir) if headless else task
        result, l0_seconds, reviewed = work.result()
    return _finish(target, out_dir, cache_dir, result, l0_seconds, reviewed, drawn)


def _finish(target: Path, out_dir: Path, cache_dir: Path, result: L0Result, l0_seconds: float, reviewed: dict[str, Any] | None,
            drawn: dict[str, Any] | None) -> int:  # fmt: skip
    hidden = [*result.scoped_findings]
    print_summary(result)
    verdict = combined_verdict(result, hidden=hidden, review=reviewed)
    written = write_outputs(out_dir, target, verdict, result, l0_seconds=l0_seconds, hidden=hidden, review=reviewed)
    record_run(out_dir, target, verdict.status, verdict.text, verdict.counts, cache_dir)
    if reviewed is not None:
        print(_review_lines(reviewed))
    print(format_verdict(verdict, [str(p) for p in written]))
    print("See it in the app: run vibesecure (no command) to open the dashboard.")
    if drawn is not None:
        print(_map_line(drawn, out_dir))
    complete = result.complete and reviewed is not None and reviewed.get("status") == "done"
    return exit_code(complete, len(result.project_findings) + len(review_findings(reviewed)))


def _review_lines(reviewed: dict[str, Any]) -> str:
    found = review_findings(reviewed)
    lines = [f"\nSecurity review (Claude Code): {len(found)} finding(s) stand, {len(reviewed.get('dismissed') or [])} disproved by the refuter"]
    for f in sorted(found, key=lambda f: (-SEVERITY_RANK[f.severity], f.evidence.file))[:30]:
        ids = f.attrs.get("owasp")
        lines.append(f"  [{f.severity.value:<8}] {f.evidence.file}:{f.evidence.start_line}  {f.title}  ({','.join(str(i) for i in ids) if isinstance(ids, list) else ''})")
    cats = ((reviewed.get("coverage") or {}).get("categories") or {}).values()
    left = sum(1 for c in cats if c.get("status") == "not_reviewed")
    if left:
        lines.append(f"  {left} OWASP categories were not reviewed (report.json lists them)")
    return "\n".join(lines)


def rerun_review(out_dir: Path) -> int:
    """`review run`: the security review again on a finished scan (the scanners' results are read, not run again)."""
    from vibesecure.cli import agent_runner, review_runner

    out_dir = out_dir.resolve()
    try:
        target = Path(str(json.loads((out_dir / REPORT_FILE).read_text(encoding="utf-8"))["target"]))
        saved = json.loads((out_dir / "l0.json").read_text(encoding="utf-8"))
        # a scan from before 2026-11-14 also saved the dependency tree, which nothing reads any more
        result = L0Result.model_validate({k: v for k, v in saved.items() if k in L0Result.model_fields})
        stats = json.loads((out_dir / "run-stats.json").read_text(encoding="utf-8"))
    except (OSError, ValueError, KeyError) as exc:
        print(f"error: {out_dir} is not a finished scan ({exc.__class__.__name__})", file=sys.stderr)
        return EXIT_USAGE
    if not agent_runner.available("claude-code"):
        print("error: the security review runs on Claude Code, which was not found", file=sys.stderr)
        return EXIT_USAGE
    reviewed = review_runner.review(out_dir, target, result.project_findings, result.findings)
    return _finish(target, out_dir, default_cache_dir(), result, float((stats.get("seconds") or {}).get("l0_scanners") or 0), reviewed, None)


def _map_line(task: dict[str, object], out_dir: Path) -> str:
    if task.get("next") == "done":
        return f"\nMap: {task.get('page')} ({task.get('files')} files; `vibesecure app` shows it)"
    if task.get("next") == "stopped":
        return f"\nMap: not finished ({str(task.get('reason') or '')[:300]}). `vibesecure map run {out_dir}` tries again."
    return (f"\nMap: drawn by your coding agent. `vibesecure map run {out_dir}` runs Claude Code for it; or give your agent "
            f"{out_dir / 'map-task.json'} (one subagent per batch, then `vibesecure map step {out_dir}` until it says done).")


def _drop_old_page(out_dir: Path) -> None:
    """A page an older engine left in this output folder is removed, so the app says how to finish the new map instead of
    showing (or calling stale) the old one. Only our own file in our own folder; anything else is left alone."""
    page = out_dir / HTML_FILE
    try:
        head = page.read_bytes()[:2048]
    except OSError:
        return
    if f'name="{PAGE_MARK_NAME}" content="{PAGE_MARK}"'.encode() not in head and f'name="{PAGE_MARK_NAME}"'.encode() in head:
        page.unlink()


def show_graph(out_dir: Path, open_page: bool = False) -> int:
    """The map page of a finished scan, rebuilt from its files (nothing is scanned again)."""
    out_dir = out_dir.resolve()
    page = write_page(out_dir, _scanned_name(out_dir))
    if page is None:
        print(f"error: no map in {out_dir} yet (no graph.json); `vibesecure map step {out_dir}` says what your coding agent still has to do", file=sys.stderr)
        return EXIT_USAGE
    print(f"Graph page: {page}")
    if open_page:
        webbrowser.open(page.as_uri())
    return EXIT_CLEAN


def _scanned_name(out_dir: Path) -> str:
    """The name of the scanned folder, from report.json when there is one."""
    try:
        target = json.loads((out_dir / REPORT_FILE).read_text(encoding="utf-8"))["target"]
        return Path(str(target)).name or str(target)
    except (OSError, ValueError, KeyError):
        return out_dir.name


def ship_dispatch(args: argparse.Namespace) -> int:
    """`ship`: one Ship run on a finished scan. Exit 0 on go, 1 on no-go, 3 when not ready to call, 2 on a usage error."""
    from vibesecure.improve import ship as ship_run

    try:
        shown = ship_run.run(args.out, url=args.url, supabase_url=args.supabase_url, supabase_key=ship_run.supabase_key_from_env())
    except ValueError as exc:  # ShipError, and a bad address
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_USAGE
    v = shown["verdict"]
    for line in [*v["rule_blockers"], *[f"agent: {c['title']}" for c in shown["concerns"] if c["id"] in v["agent_blockers"]]][:20]:
        print(f"  blocks: {line}")
    for line in v["not_checked"][:20]:
        print(f"  not checked: {line}")
    if shown.get("explanation"):
        print(f"\n{shown['explanation']}")
    print(f"\nShip: {v['verdict'].replace('_', '-')}{' (repository only: give --url to check the deployed site)' if v['repository_only'] else ''}. "
          "See it in the app: run vibesecure (no command).")
    return {"go": 0, "no_go": 1, "no_go_agent": 1}.get(v["verdict"], 3)


def posture_dispatch(args: argparse.Namespace) -> int:
    """`posture`: the controls scorecard of a finished scan, after Ship. Exit 0 when built, 2 when it cannot start."""
    from vibesecure.improve import posture

    try:
        shown = posture.run(args.out)
    except ValueError as exc:  # PostureError: Ship has not run on the current code
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_USAGE
    card, plan = shown["scorecard"], shown["roadmap"]
    for c in card["controls"]:
        if c["state"] == "unprotected":
            print(f"  unprotected: {c['control']} {c['title']}")
    if plan["steps"]:
        print(f"\nNext (ordered by {plan['ordered_by']}):")
        for n, s in enumerate(plan["steps"][:5], 1):
            print(f"  {n}. {' + '.join(s['titles'])}" + (f": {s['note']}" if s.get("note") else ""))
    s, before = card["score"], shown.get("previous_score")
    change = f" ({s['percent'] - before:+d} since the last run)" if before is not None and s["percent"] is not None else ""
    print(f"\nPosture: {s['percent']}%{change}. {s['protected']} protected, {s['unprotected']} unprotected, "
          f"{s['unknown']} unknown, {s['not_applicable']} not applicable. See it in the app: run vibesecure (no command).")
    return 0


def review(args: argparse.Namespace) -> int:
    """`review run`: the security review of a finished scan. `review chat`: questions people asked in the app, for the
    user's coding agent (the waiting-tool route)."""
    if args.review_command == "run":
        return rerun_review(args.out)
    try:
        if args.reply:
            cid, text = args.reply
            chats.reply(args.out, cid, Path(text[1:]).read_text(encoding="utf-8") if text.startswith("@") else text, "agent")
            print("answer recorded")
        else:
            item = chats.wait_open(args.out, min(max(args.wait, 0), 50)) if args.wait else chats.next_open(args.out)
            print(json.dumps(item and {**item, "scan_folder": str(args.out), "overview": chat_context.overview(args.out), "user_notes": memory.notes_text()}, indent=1))
    except (OSError, ValueError) as exc:  # (ChatError is a ValueError)
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_USAGE
    return 0


def attack_dispatch(args: argparse.Namespace) -> int:
    """The red team verbs: `run` (start a run), `serve` (host the gated tools, launched by Claude Code), and the
    watcher-side `approve`/`reject`/`pending`. VibeSecure makes no model call of its own; it starts the person's Claude
    Code and owns the ledger, the gate and the tools."""
    from vibesecure.attack.approve import pending_steps, write_decision
    from vibesecure.attack.ledger import Ledger

    if args.attack_command == "serve":
        from vibesecure.attack.serve import serve

        return serve(args.out, args.workdir, args.map_dir)
    if args.attack_command in ("approve", "reject"):
        write_decision(args.out.resolve(), args.step_id, args.attack_command == "approve")
        print(f"{args.step_id} {args.attack_command}d")
        return EXIT_CLEAN
    if args.attack_command == "graph":
        from vibesecure.attack.graph import ATTACK_HTML_FILE, write_attack_graph

        try:
            run = Ledger.load(args.out.resolve()).run
        except (OSError, ValueError) as exc:
            print(f"error: {args.out} is not a red team run ({exc.__class__.__name__})", file=sys.stderr)
            return EXIT_USAGE
        page = write_attack_graph(args.out.resolve() / ATTACK_HTML_FILE, run)
        print(f"Attack path: {page}")
        if args.open_page:
            webbrowser.open(page.as_uri())
        return EXIT_CLEAN
    if args.attack_command == "pending":
        try:
            run = Ledger.load(args.out.resolve()).run
        except (OSError, ValueError) as exc:
            print(f"error: {args.out} is not a red team run ({exc.__class__.__name__})", file=sys.stderr)
            return EXIT_USAGE
        waiting = pending_steps(run, args.out.resolve())
        if not waiting:
            print("nothing is waiting for approval")
        for step in waiting:
            print(f"{step.id}  {step.kind.value}: {step.summary}\n    {step.action[:500]}")
        return EXIT_CLEAN
    return attack_run_cmd(args)


def attack_run_cmd(args: argparse.Namespace) -> int:
    """`attack run URL`: set the run up (target, scope, mode), then launch the orchestrator."""
    import re
    from datetime import datetime

    from vibesecure.attack.ledger import Ledger
    from vibesecure.attack.runner import run_attack
    from vibesecure.schema.attack import AttackMode, AttackScope

    url = str(args.url)
    if not re.match(r"^https?://", url):
        print(f"error: the target must be an http(s) URL you are running, got {url!r}", file=sys.stderr)
        return EXIT_USAGE
    if args.scope in ("feature", "endpoint") and not args.focus:
        print(f"error: --scope {args.scope} needs --focus (the {args.scope} to aim at)", file=sys.stderr)
        return EXIT_USAGE
    host = re.sub(r"[^A-Za-z0-9._-]+", "_", url.split("://", 1)[1]) or "target"
    out_dir = (args.out / f"{host}-{datetime.now():%Y%m%d-%H%M%S}").resolve()
    ledger = Ledger.create(
        out_dir, target_url=url, scope=AttackScope(args.scope), mode=AttackMode(args.mode),
        focus=args.focus if args.scope in ("feature", "endpoint") else None,
    )  # fmt: skip
    aim = f"{args.scope} {args.focus}" if args.focus else "the whole app"
    print(f"Red team run {ledger.run.id} against {url} ({aim}), {args.mode} mode. Ledger: {ledger.path}\n", flush=True)
    return run_attack(out_dir, args.app_dir, map_dir=args.map)


def evaluate_dispatch(args: argparse.Namespace) -> int:
    """`vibesecure evaluate generate | endpoints | confirm | run`."""
    from vibesecure.cli import agent_runner
    from vibesecure.evaluate import run as ev_run
    from vibesecure.evaluate.generate import generate

    if not (args.out / ".cache" / "scan.json").is_file():
        print(f"no map scan in {args.out}: run vibesecure scan first", file=sys.stderr)
        return 2
    if args.evaluate_command in ("generate", "run") and not agent_runner.available("claude-code"):
        print("Claude Code is not installed: Evaluate writes and judges its test cases with it", file=sys.stderr)
        return 2
    if args.evaluate_command == "generate":
        done = generate(args.out)
        print(json.dumps({k: done[k] for k in ("status", "features", "cases", "dropped")}, indent=1))
        return 0 if done["status"] == "done" else 1
    try:
        cases = ev_run.load_set(args.out)
    except (OSError, ValueError):
        print("no test cases yet: run vibesecure evaluate generate first", file=sys.stderr)
        return 2
    if args.evaluate_command == "endpoints":
        for e in cases.endpoints:
            n = sum(1 for c in cases.cases if c.feature == e.feature)
            print(f"{'confirmed' if e.confirmed else 'NOT confirmed'}  {e.feature}: {e.method.value} {e.path}  answer at {e.answer_path}"
                  f"  tools at {e.tools_path or '(not reported)'}  body {json.dumps(e.body)}  ({n} case(s))")
        return 0
    if args.evaluate_command == "confirm":
        try:
            ep = ev_run.confirm(args.out, args.feature)
        except KeyError:
            print(f"no endpoint for {args.feature!r}; see vibesecure evaluate endpoints", file=sys.stderr)
            return 2
        print(f"confirmed {ep.feature}: {ep.method.value} {ep.path}")
        return 0
    done = ev_run.evaluate(args.out, args.target)
    print(json.dumps({"id": done["id"], **done["totals"], "pass_rate": done["pass_rate"]}, indent=1))
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="vibesecure", description="With no command, opens the local app (the dashboard): scan, red team and Evaluate from one window.")
    sub = parser.add_subparsers(dest="command")
    default_out = default_cache_dir() / "scans"
    scan_parser = sub.add_parser("scan", help="scan a repository (read-only)")
    scan_parser.add_argument("path", type=Path)
    scan_parser.add_argument("--out", type=Path, default=default_out)
    scan_parser.add_argument("--no-map", action="store_true", help="do not start Claude Code to draw the map (its first task is still written)")
    scan_parser.add_argument("--no-review", action="store_true", help="do not run the security review (Claude Code)")
    graph_parser = sub.add_parser("graph", help="write graph.html (the map as bubbles) for a finished scan")
    graph_parser.add_argument("out", type=Path, nargs="?", default=default_out, help="the scan's output directory")
    graph_parser.add_argument("--open", action="store_true", dest="open_page", help="open the page in the browser")
    review_parser = sub.add_parser("review", help="the security review of a finished scan, and questions people asked in the app")
    review_sub = review_parser.add_subparsers(dest="review_command", required=True)
    run_parser = review_sub.add_parser("run", help="run the security review again on a finished scan, with your Claude Code")
    run_parser.add_argument("out", type=Path, help="the scan's output directory")
    chat_parser = review_sub.add_parser("chat", help="questions people asked in the VibeSecure app: show the next one, or answer it")
    chat_parser.add_argument("--out", type=Path, default=default_out)
    chat_parser.add_argument("--wait", type=int, default=0, metavar="SECONDS", help="wait up to this long (at most 50) for a question instead of returning at once; call it again after each reply")
    chat_parser.add_argument("--reply", nargs=2, metavar=("CONVERSATION_ID", "ANSWER"), help="answer the open question in a conversation (plain text, or @file)")
    app_parser = sub.add_parser("app", help="open the local app: the reports of your finished scans (listens on this machine only)")
    app_parser.add_argument("--port", type=int, default=0, help="port to listen on (default: any free port)")
    app_parser.add_argument("--no-open", action="store_true", help="print the address but do not open the browser")
    map_parser = sub.add_parser("map", help="draw the map of a repository with your coding agent: `map start` writes the first task, `map step` checks the answers and says what is next")
    map_sub = map_parser.add_subparsers(dest="map_command", required=True)
    map_start = map_sub.add_parser("start", help="scan a repository (read-only) and write the task for the architecture (JSON)")
    map_start.add_argument("path", type=Path)
    map_start.add_argument("--out", type=Path, default=None, help="where the map's files go (default: your cache folder; never inside the repository)")
    map_run = map_sub.add_parser("run", help="draw the map of a scan with your Claude Code, to the end: runs each task and `map step` until done")
    map_run.add_argument("out", type=Path)
    map_step = map_sub.add_parser("step", help="check the answers of the last round and print the next batches, or write graph.html when done (JSON)")
    map_step.add_argument("out", type=Path)
    mcp_parser = sub.add_parser("mcp", help="serve the app's chat questions to your coding agent over stdio (no network)")
    mcp_parser.add_argument("--out", type=Path, default=default_out, help="the scan's output directory")
    attack_parser = sub.add_parser("attack", help="red team: test a running app you give a URL for (the OWASP Web/LLM/Agentic Top 10 against the live app)")
    attack_sub = attack_parser.add_subparsers(dest="attack_command", required=True)
    attack_run = attack_sub.add_parser("run", help="start a red team run against a running app (you run the app; VibeSecure acts only through approved, gated actions)")
    attack_run.add_argument("url", help="the URL of the running app to attack")
    attack_run.add_argument("--scope", choices=["feature", "endpoint", "repo"], default="repo", help="aim at one feature, one endpoint, or the whole app (default: repo)")
    attack_run.add_argument("--focus", default=None, help="the feature or endpoint to aim at, when --scope is feature or endpoint")
    attack_run.add_argument("--mode", choices=["auto", "manual"], default="manual", help="manual: approve each script and request first (default); auto: run freely, still logged")
    attack_run.add_argument("--app-dir", type=Path, default=Path.cwd(), help="the working directory scripts run in, e.g. where the app can be started (default: current directory)")
    attack_run.add_argument("--map", type=Path, default=None, help="a finished scan's output folder, so the red team can look at its map (optional)")
    attack_run.add_argument("--out", type=Path, default=default_cache_dir() / "attacks", help="where the attack ledger goes")
    attack_serve = attack_sub.add_parser("serve", help="(internal) host the red team's gated MCP tools over stdio; Claude Code launches this")
    attack_serve.add_argument("out", type=Path, help="the run's output directory")
    attack_serve.add_argument("--workdir", type=Path, default=Path.cwd(), help="the working directory scripts run in")
    attack_serve.add_argument("--map-dir", type=Path, default=None, help="a scan folder to read the map from")
    attack_approve = attack_sub.add_parser("approve", help="approve a pending action in a running red team (manual mode)")
    attack_approve.add_argument("out", type=Path, help="the run's output directory")
    attack_approve.add_argument("step_id", help="the pending step's id (see `attack pending`)")
    attack_reject = attack_sub.add_parser("reject", help="reject a pending action in a running red team (manual mode)")
    attack_reject.add_argument("out", type=Path, help="the run's output directory")
    attack_reject.add_argument("step_id", help="the pending step's id")
    attack_pending = attack_sub.add_parser("pending", help="list the actions a running red team is waiting for you to approve")
    attack_pending.add_argument("out", type=Path, help="the run's output directory")
    attack_graph = attack_sub.add_parser("graph", help="(re)build the attack-path page (attack.html) for a run and optionally open it")
    attack_graph.add_argument("out", type=Path, help="the run's output directory")
    attack_graph.add_argument("--open", action="store_true", dest="open_page", help="open the page in the browser")
    evaluate_parser = sub.add_parser("evaluate", help="check that the app's AI features do what they promise for an ordinary user (reliability)")
    evaluate_sub = evaluate_parser.add_subparsers(dest="evaluate_command", required=True)
    evaluate_gen = evaluate_sub.add_parser("generate", help="write test cases for a finished scan with your Claude Code (Sonnet 5.5); code keeps only what it can check")
    evaluate_gen.add_argument("out", type=Path, help="the scan's output directory")
    evaluate_eps = evaluate_sub.add_parser("endpoints", help="list each AI feature's endpoint and whether you have confirmed it")
    evaluate_eps.add_argument("out", type=Path, help="the scan's output directory")
    evaluate_conf = evaluate_sub.add_parser("confirm", help="confirm one feature's endpoint after checking it; only confirmed endpoints are sent cases")
    evaluate_conf.add_argument("out", type=Path, help="the scan's output directory")
    evaluate_conf.add_argument("feature", help="the feature's name, as `evaluate endpoints` lists it")
    evaluate_run = evaluate_sub.add_parser("run", help="send the confirmed cases to your running app and score them (Claude Code, Sonnet 5.5, judges)")
    evaluate_run.add_argument("out", type=Path, help="the scan's output directory")
    evaluate_run.add_argument("--target", required=True, help="the running app's URL, e.g. http://localhost:3000; nothing else is contacted")
    ship_parser = sub.add_parser("ship", help="is this safe to deploy? the readiness checklist, read-only checks of the deployed URL, and one go/no-go verdict (Claude Code, Sonnet 5.5)")
    ship_parser.add_argument("out", type=Path, help="the scan's output directory")
    ship_parser.add_argument("--url", help="the deployed app's address; only read-only requests to its origin (and plain http:// on the same host)")
    ship_parser.add_argument("--supabase-url", help="the Supabase project URL, to count the rows the anon user can read (its anon key in VIBESECURE_SUPABASE_ANON_KEY)")
    posture_parser = sub.add_parser("posture", help="the controls scorecard behind Ship's verdict: 40 controls, each protected, unprotected, not applicable or unknown, and one score (run Ship first)")
    posture_parser.add_argument("out", type=Path, help="the scan's output directory")
    args = parser.parse_args(argv)
    if args.command == "ship":
        return ship_dispatch(args)
    if args.command == "posture":
        return posture_dispatch(args)
    if args.command is None:  # `vibesecure` (or `uvx vibesecure`) on its own opens the dashboard
        from vibesecure.cli.app_server import serve as serve_app

        return serve_app(0, open_browser=True)
    if args.command == "evaluate":
        return evaluate_dispatch(args)
    if args.command == "mcp":
        from vibesecure.cli.mcp_server import serve  # imported here: the server's dependencies load only when it is used

        return serve(args.out)
    if args.command == "attack":
        return attack_dispatch(args)
    if args.command == "app":
        from vibesecure.cli.app_server import serve as serve_app  # imported here: the server loads only when it is used

        return serve_app(args.port, open_browser=not args.no_open)
    if args.command == "review":
        return review(args)
    if args.command == "map":
        from vibesecure.l1.fpscan.pipeline import start as map_start_run
        from vibesecure.l1.fpscan.pipeline import step as map_step_run

        if args.map_command == "start":
            target = args.path.resolve()
            out = (args.out or default_cache_dir() / "maps" / target.name).resolve()
            if out == target or target in out.parents:
                print(f"refusing to write inside the scanned repository: {out}", file=sys.stderr)
                return 2
            print(json.dumps(map_start_run(str(target), str(out)), indent=1))
            return 0
        if args.map_command == "run":
            from vibesecure.cli import map_runner

            done = map_runner.draw(args.out)
            print(_map_line(done, args.out.resolve()))
            return 0 if done.get("next") == "done" else 1
        result = map_step_run(str(args.out))
        print(json.dumps(result, indent=1))
        return 0 if result["next"] in ("done", "author", "describe") else 1
    if args.command == "graph":
        return show_graph(args.out, open_page=args.open_page)
    return scan(args.path, args.out, draw_map=not args.no_map, review=not args.no_review)


if __name__ == "__main__":
    raise SystemExit(main())
