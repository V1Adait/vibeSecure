"""Run a red team: launch the person's Claude Code as the orchestrator, pointed at our gated MCP server, and stream what
it does. VibeSecure makes no model call of its own; this starts the person's agent (the same pattern as the scan) and
owns the ledger, the gate and the tools. In manual mode a watcher thread prompts the person on the terminal for each
pending action (the app does this in its own window); in auto mode actions just run and are logged.
"""

from __future__ import annotations

import sys
import threading
from pathlib import Path

from vibesecure.attack.approve import pending_steps, write_decision
from vibesecure.attack.coverage import counts, coverage_table
from vibesecure.attack.launch import orchestrator_args, write_launch_files
from vibesecure.attack.ledger import Ledger
from vibesecure.attack.prompts import orchestrator_prompt
from vibesecure.cache import snapshot
from vibesecure.schema.attack import AttackMode

ATTACK_TIMEOUT = 3600  # a run is given up to an hour; a time limit only ends a run that hangs


def _serve_command(out_dir: Path, workdir: Path, map_dir: Path | None) -> list[str]:
    cmd = [sys.executable, "-m", "vibesecure.cli.main", "attack", "serve", str(out_dir), "--workdir", str(workdir)]
    if map_dir is not None:
        cmd += ["--map-dir", str(map_dir)]
    return cmd


def _terminal_watcher(out_dir: Path, stop: threading.Event) -> None:
    """Manual mode on a terminal: show each pending action and ask. The app replaces this with its own dialog."""
    seen: set[str] = set()
    while not stop.wait(0.5):
        try:
            run = Ledger.load(out_dir).run
        except (OSError, ValueError):
            continue
        for step in pending_steps(run, out_dir):
            if step.id in seen:
                continue
            seen.add(step.id)
            print(f"\n[approval needed] {step.kind.value}: {step.summary}\n    {step.action[:500]}", flush=True)
            answer = input("    approve? [y/N] ").strip().lower()
            write_decision(out_dir, step.id, answer in ("y", "yes"))


def run_attack(out_dir: Path, workdir: Path, map_dir: Path | None = None, timeout: float = ATTACK_TIMEOUT) -> int:
    from vibesecure.cli import agent_runner

    out_dir = out_dir.resolve()
    if not agent_runner.available("claude-code"):
        print("error: the red team runs on Claude Code, which was not found", file=sys.stderr)
        return 2
    ledger = Ledger.load(out_dir)
    snapshot.record(out_dir, workdir.resolve())  # what code this run tests (decided 2026-11-20)
    from vibesecure.attack import routes

    from vibesecure.attack import recheck

    ai_routes = routes.for_attack(map_dir, out_dir, say=lambda s: print(s, file=sys.stderr, flush=True))  # on demand (2026-11-25)
    to_recheck = recheck.for_attack(map_dir, out_dir)  # the scan's findings whose file changed since the scan (2026-11-25)
    from vibesecure.attack import stages

    stages.record(out_dir, map_dir, map_dir, ai_routes, routes.why_none(map_dir) if ai_routes is None else None, to_recheck)
    mcp_path, agents_path = write_launch_files(out_dir, _serve_command(out_dir, workdir.resolve(), map_dir))
    args = orchestrator_args(mcp_path, agents_path)
    prompt = orchestrator_prompt(ledger.run, map_available=map_dir is not None and (map_dir / "graph.json").is_file(), ai_routes=ai_routes, recheck=to_recheck)

    stop = threading.Event()
    if ledger.run.mode is AttackMode.MANUAL and sys.stdin and sys.stdin.isatty():
        threading.Thread(target=_terminal_watcher, args=(out_dir, stop), daemon=True).start()
    elif ledger.run.mode is AttackMode.MANUAL:
        print(f"Manual mode: approve actions from the app, or with `vibesecure attack approve {out_dir} <step-id>`.", flush=True)

    error = None
    try:
        for event in agent_runner.run("claude-code", prompt, cwd=out_dir, args=args, timeout=timeout, progress=True, usage=True):
            if "delta" in event:
                print(event["delta"], end="", flush=True)
            elif "progress" in event:
                print(f"\n· {event['progress']}", flush=True)
            elif "error" in event:
                error = event["error"]
    finally:
        stop.set()

    ledger = Ledger.load(out_dir)
    ledger.set_status("stopped" if error else "done")
    _print_summary(ledger)
    _write_graph(ledger)
    if error:
        print(f"\nThe orchestrator stopped: {error}", file=sys.stderr)
        return 1
    return 0


def _print_summary(ledger: Ledger) -> None:
    run = ledger.run
    table = coverage_table(run)
    c = counts(table)
    proven = [cat for cat, v in table.items() if v.value == "proven"]
    print(f"\n\nRed team run {run.id}: {len(run.steps)} step(s).")
    print(f"OWASP coverage: {c['proven']} proven, {c['attempted']} attempted, {c['not_applicable']} not applicable, {c['not_attempted']} not attempted.")
    if proven:
        print("Proven: " + ", ".join(proven))
    print(f"Ledger: {ledger.path}")


def _write_graph(ledger: Ledger) -> None:
    from vibesecure.attack.graph import ATTACK_HTML_FILE, write_attack_graph

    page = write_attack_graph(ledger.path.parent / ATTACK_HTML_FILE, ledger.run)
    print(f"Attack path: {page}")
