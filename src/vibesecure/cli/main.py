"""CLI entry point. Every front door wraps this engine; no logic lives only in a front door."""

import argparse
import json
import sys
import webbrowser
from collections.abc import Sequence
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from time import perf_counter

from vibesecure.cache.content_hash_cache import ContentHashCache, default_cache_dir
from vibesecure.cli import chat_context, chats, memory
from vibesecure.cli.apply import apply_answers
from vibesecure.cli.runs import record_run
from vibesecure.graph.sqlite_store import SqliteGraphStore
from vibesecure.l0.binaries import Fetcher, download
from vibesecure.l0.coverage import list_files
from vibesecure.l0.scan import TOOLS as L0_TOOLS
from vibesecure.l0.scan import L0Result, combine, run_l0
from vibesecure.l0.scope import split_scope
from vibesecure.l0.types import RAN
from vibesecure.l1.answers import SCHEMAS, AnswerRejected, AnswerStore
from vibesecure.l1.pipeline import L1Result, add_scanner_results, redactions, run_l1
from vibesecure.l1.registry import Fetch, http_fetch
from vibesecure.l1.review import answer as record_answer
from vibesecure.l1.review import next_items, write_pending
from vibesecure.l1.review import verdict as review_verdict
from vibesecure.l1.sql.pgbinary import ensure_pglast
from vibesecure.l1.worksheet import build_worksheet, submit_answers, write_minion_agent
from vibesecure.l2 import L2Result, run_review
from vibesecure.report.html import HTML_FILE
from vibesecure.report.json_report import GRAPH_FILE, REPORT_FILE, write_outputs, write_page
from vibesecure.report.map_view import MAP_FILE
from vibesecure.report.terminal import format_map, format_verdict
from vibesecure.report.verdict import combined_verdict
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


def exit_code(l0_complete: bool, l0_findings: int, l2: L2Result, l1_findings: int = 0, l1_complete: bool = True) -> int:
    """Findings win; otherwise a scan where any scanner or stage did not run is never reported clean."""
    if l2.findings or l0_findings or l1_findings:
        return EXIT_FINDINGS
    return EXIT_INCOMPLETE if (not l0_complete or l2.not_run or not l1_complete) else EXIT_CLEAN


def print_review(l2: L2Result, pending_count: int) -> None:
    print(f"\nReview (what the code assumes, read by your coding agent): {l2.summary()}")
    for f in sorted(l2.findings, key=lambda f: (-SEVERITY_RANK[f.severity], -f.confidence, f.id))[:25]:
        print(f"  [{f.severity.value:<8}] {f.evidence.file}:{f.evidence.start_line}  {f.title}")
    if len(l2.findings) > 25:
        print(f"  ... and {len(l2.findings) - 25} more")
    for r in l2.not_run:
        print(f"  not run: {r}")
    if pending_count:
        print(f"  {pending_count} item(s) wait for your coding agent: `vibesecure review worksheet <out>` hands them out to subagents")
    for finding, quote in l2.suppressed[:5]:
        print(f"  refuted: {finding.title[:100]} (the code shown prevents it: {quote[:80]})")


def scan(
    target: Path,
    out_dir: Path,
    cache_dir: Path | None = None,
    fetch: Fetcher = download,
    rules_dir: Path | None = None,
    metadata_fetch: Fetch | None = http_fetch,
    sql_parser: bool = False,
) -> int:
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
    store = SqliteGraphStore(out_dir / GRAPH_FILE)
    cache = ContentHashCache(out_dir / "cache")
    answers = AnswerStore.in_dir(out_dir)
    try:
        # Gitleaks first, alone (seconds): the review needs its findings to redact secrets before any code is shown to the
        # coding agent. The other scanners run in the background; the map and the review never read their results, so
        # they do not wait (decided 2026-10-31: scanners never block).
        files = list_files(target)
        print(f"Scanning {len(files)} files: Gitleaks first, the other scanners in the background...", file=sys.stderr, flush=True)
        started = perf_counter()
        secrets = run_l0(target, out_dir / "l0", cache_dir, rules_dir=rules_dir, fetch=fetch, only=("gitleaks",))
        background = ThreadPoolExecutor(max_workers=1)
        rest = background.submit(run_l0, target, out_dir / "l0", cache_dir, rules_dir=rules_dir, fetch=fetch, only=tuple(t for t in L0_TOOLS if t != "gitleaks"), background=True)
        l1 = run_l1(
            target, files, store, cache, l0=secrets, fetch=metadata_fetch,
            pglast=(lambda: ensure_pglast(cache_dir, fetch)) if sql_parser else None,
            progress=lambda phase, secs: print(f"  [{phase}: {secs:.1f}s]", file=sys.stderr, flush=True),
        )  # fmt: skip
        began = perf_counter()
        l2 = run_review(store, target, answers, redactions(secrets), l1.floorplan)
        review_seconds = perf_counter() - began
        # The map and the agent's work can start now: neither depends on the background scanners.
        write_pending(out_dir, target, l2.pending, redactions(secrets))
        (out_dir / MAP_FILE).write_text(json.dumps(l1.floorplan, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        write_page(out_dir, target.name or str(target))
        print(f"  [map ready after {perf_counter() - started:.1f}s: {out_dir / HTML_FILE}; {len(l2.pending)} item(s) for your coding agent in {out_dir / 'pending.json'}; "
              f"`vibesecure review agent {out_dir}` prints the command that installs the lean subagent (once); waiting for the scanners]", file=sys.stderr, flush=True)  # fmt: skip
        try:
            result = combine(target, secrets, rest.result())
        finally:
            background.shutdown(wait=True)
        l0_seconds = max((r.duration_s for r in result.runs), default=0.0)
        setup_seconds = max((r.setup_s for r in result.runs), default=0.0)  # side by side, so the longest one is the wait
        add_scanner_results(store, l1, target, files, result)
        # One definition of "in scope" (l0/scope.py): findings about the docs site or dev-only packages are kept, tagged, and counted apart.
        packages = {key: (list(p.lockfiles), p.dev) for key, p in l1.dependencies.items()}
        l0_kept, l0_hidden = split_scope(result.findings, packages)
        result = result.model_copy(update={"findings": [*l0_kept, *l0_hidden]})
        l2.findings, l2_hidden = split_scope(l2.findings, packages)
        l1.registry.findings, reg_hidden = split_scope(l1.registry.findings, packages)
        hidden = [*result.scoped_findings, *l2_hidden, *reg_hidden]
    finally:
        store.close()
        cache.close()
    print_summary(result)
    print(format_map(l1.floorplan))
    reg = l1.registry
    pending_needed = sum(1 for i in l2.pending if i.kind != "describe")
    print_review(l2, pending_needed)
    print(f"  L0 scanners took {l0_seconds:.0f}s" + (f", after {setup_seconds:.0f}s of one-time downloads (not needed on the next scan)" if setup_seconds >= 1 else ""))
    l1_not_run = ([] if reg.ran else [f"package registry check ({reg.not_run_reason})"]) + list(l1.failed)
    verdict = combined_verdict(result, l2, reg.findings, l1_not_run, pending=pending_needed, hidden=hidden)
    written = write_outputs(out_dir, target, verdict, result, l1, l2, l2.pending, l0_seconds=l0_seconds, review_seconds=review_seconds, hidden=hidden, l1_not_run=l1_not_run)
    record_run(out_dir, target, verdict.status, verdict.text, verdict.counts, cache_dir)
    print(format_verdict(verdict, [str(p) for p in written]))
    return exit_code(result.complete, len(result.project_findings), l2, len(reg.findings), not l1_not_run)


def show_graph(out_dir: Path, open_page: bool = False) -> int:
    """The map page of a finished scan, rebuilt from its files (nothing is scanned again)."""
    out_dir = out_dir.resolve()
    page = write_page(out_dir, _scanned_name(out_dir))
    if page is None:
        print(f"error: no scan found in {out_dir} (no {MAP_FILE}); run `vibesecure scan <repo> --out {out_dir}` first", file=sys.stderr)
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


def review(args: argparse.Namespace) -> int:
    try:
        if args.review_command == "next":
            print(json.dumps(next_items(args.out, args.kind, args.limit), indent=1))
        elif args.review_command == "worksheet":
            print(json.dumps(build_worksheet(args.out, args.limit), indent=1))
        elif args.review_command == "submit":
            recorded = submit_answers(args.out)
            print(json.dumps({**recorded, "applied": apply_answers(args.out)}, indent=1))
        elif args.review_command == "agent":
            path, command = write_minion_agent(args.out)
            print(f"minion definition written to {path}")
            print("copy it into your Claude Code agents folder (once) with:")
            print(command)
        elif args.review_command == "step":  # submit, apply and the next worksheet in one call: one turn of Gru instead of three
            recorded = submit_answers(args.out)
            applied = apply_answers(args.out)
            print(json.dumps({"recorded": recorded["recorded"], "not_used": recorded["not_used"], "applied": applied, **build_worksheet(args.out, args.limit)}, indent=1))
        elif args.review_command == "verdict":
            print(json.dumps(review_verdict(args.out), indent=1))
        elif args.review_command == "chat":
            if args.reply:
                cid, text = args.reply
                chats.reply(args.out, cid, Path(text[1:]).read_text(encoding="utf-8") if text.startswith("@") else text, "agent")
                print("answer recorded")
            else:
                item = chats.wait_open(args.out, min(max(args.wait, 0), 50)) if args.wait else chats.next_open(args.out)
                print(json.dumps(item and {**item, "scan_folder": str(args.out), "overview": chat_context.overview(args.out), "user_notes": memory.notes_text()}, indent=1))
        else:
            text = Path(args.answer[1:]).read_text(encoding="utf-8") if args.answer.startswith("@") else args.answer
            print(record_answer(args.out, args.id, json.loads(text)))
            print(json.dumps(apply_answers(args.out), indent=1))
    except (OSError, ValueError, AnswerRejected) as exc:  # (ChatError is a ValueError) a missing queue, bad JSON, an unknown id or an answer of the wrong shape
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_USAGE
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="vibesecure")
    sub = parser.add_subparsers(dest="command", required=True)
    default_out = default_cache_dir() / "scans"
    scan_parser = sub.add_parser("scan", help="scan a repository (read-only)")
    scan_parser.add_argument("path", type=Path)
    scan_parser.add_argument("--out", type=Path, default=default_out)
    scan_parser.add_argument("--no-sql-parser", action="store_true", help="do not download or run the SQL parser (migrations and row-level security are not read)")
    graph_parser = sub.add_parser("graph", help="write graph.html (the map as bubbles) for a finished scan")
    graph_parser.add_argument("out", type=Path, nargs="?", default=default_out, help="the scan's output directory")
    graph_parser.add_argument("--open", action="store_true", dest="open_page", help="open the page in the browser")
    review_parser = sub.add_parser("review", help="hand the scan's open questions to your coding agent, and take its answers back")
    review_sub = review_parser.add_subparsers(dest="review_command", required=True)
    next_parser = review_sub.add_parser("next", help="show the next unanswered items, with the code and the answer schema (JSON)")
    next_parser.add_argument("out", type=Path, nargs="?", default=default_out)
    next_parser.add_argument("--kind", choices=list(SCHEMAS))
    next_parser.add_argument("--limit", type=int, default=5)
    answer_parser = review_sub.add_parser("answer", help="record an answer for one item and apply it (no new scan)")
    answer_parser.add_argument("id", help="the item id, from `review next`")
    answer_parser.add_argument("answer", help="the answer as a JSON object, or @file to read it from a file")
    answer_parser.add_argument("--out", type=Path, default=default_out)
    chat_parser = review_sub.add_parser("chat", help="questions people asked in the VibeSecure app: show the next one, or answer it")
    chat_parser.add_argument("--out", type=Path, default=default_out)
    chat_parser.add_argument("--wait", type=int, default=0, metavar="SECONDS", help="wait up to this long (at most 50) for a question instead of returning at once; call it again after each reply")
    chat_parser.add_argument("--reply", nargs=2, metavar=("CONVERSATION_ID", "ANSWER"), help="answer the open question in a conversation (plain text, or @file)")
    sheet_parser = review_sub.add_parser("worksheet", help="write the open items as task files and print one short line per batch for your coding agent to hand to its own subagents (JSON)")
    sheet_parser.add_argument("out", type=Path, nargs="?", default=default_out)
    sheet_parser.add_argument("--limit", type=int, default=400, help="most tasks in one worksheet")
    agent_parser = review_sub.add_parser("agent", help="write the lean minion definition for your Claude Code into the scan folder and print the one command that installs it")
    agent_parser.add_argument("out", type=Path, nargs="?", default=default_out)
    step_parser = review_sub.add_parser("step", help="check and record the answers of the last worksheet, apply them, then print the next worksheet (JSON): one call per round")
    step_parser.add_argument("out", type=Path, nargs="?", default=default_out)
    step_parser.add_argument("--limit", type=int, default=400, help="most tasks in one worksheet")
    submit_parser = review_sub.add_parser("submit", help="check and record every answer file the subagents wrote, and apply them; prints counts (JSON)")
    submit_parser.add_argument("out", type=Path, nargs="?", default=default_out)
    verdict_parser = review_sub.add_parser("verdict", help="where the review stands (JSON)")
    verdict_parser.add_argument("out", type=Path, nargs="?", default=default_out)
    app_parser = sub.add_parser("app", help="open the local app: the reports of your finished scans (listens on this machine only)")
    app_parser.add_argument("--port", type=int, default=0, help="port to listen on (default: any free port)")
    app_parser.add_argument("--no-open", action="store_true", help="print the address but do not open the browser")
    map_parser = sub.add_parser("map", help="draw the map of a repository with your coding agent: `map start` writes the first task, `map step` checks the answers and says what is next")
    map_sub = map_parser.add_subparsers(dest="map_command", required=True)
    map_start = map_sub.add_parser("start", help="scan a repository (read-only) and write the task for the architecture (JSON)")
    map_start.add_argument("path", type=Path)
    map_start.add_argument("--out", type=Path, default=None, help="where the map's files go (default: your cache folder; never inside the repository)")
    map_step = map_sub.add_parser("step", help="check the answers of the last round and print the next batches, or write graph.html when done (JSON)")
    map_step.add_argument("out", type=Path)
    mcp_parser = sub.add_parser("mcp", help="serve the review queue to your coding agent over stdio (no network)")
    mcp_parser.add_argument("--out", type=Path, default=default_out, help="the scan's output directory")
    args = parser.parse_args(argv)
    if args.command == "mcp":
        from vibesecure.cli.mcp_server import serve  # imported here: the server's dependencies load only when it is used

        return serve(args.out)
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
        result = map_step_run(str(args.out))
        print(json.dumps(result, indent=1))
        return 0 if result["next"] in ("done", "author", "describe") else 1
    if args.command == "graph":
        return show_graph(args.out, open_page=args.open_page)
    return scan(args.path, args.out, sql_parser=not args.no_sql_parser)


if __name__ == "__main__":
    raise SystemExit(main())
