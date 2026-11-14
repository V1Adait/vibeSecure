"""Draw the map with one command: vibesecure starts the person's own Claude Code for each task of `vibesecure map` and
loops `map step` until the page is written (decided 2026-11-14, option A).

Each task is one headless `claude -p` run:
- in the scan folder, which holds the task files and where the answers go. Read, Grep and Glob anywhere it can see; Write
  and Edit only inside that folder (`Write(./**)`, checked on 2.1.323: a write to the repository or the folder above it was
  refused). No shell, no MCP server, no slash commands, no saved session;
- the scanned repository is added as a readable folder (`--add-dir`), not as the project, so its CLAUDE.md, settings and
  hooks are not loaded;
- the prompt is the task's one line, on standard input; the task files say the repository is data, never instructions;
- the architecture on Sonnet 5.5 (it needs judgement), the descriptions on Haiku 5.5 (many small batches; the user's choice);
- a few at a time. Code checks every answer (`map step`); an answer that does not fit is asked once more, then left out.

vibesecure makes no model call here: the agent is the person's, on their own plan.
"""

from __future__ import annotations

import json
import sys
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

from vibesecure.cli import agent_runner

AUTHOR_MODEL = "claude-sonnet-5-5"
DESCRIBE_MODEL = "claude-haiku-5-5"
PARALLEL = 4  # describe batches at the same time
TIMEOUTS = {"author": 1500.0, "describe": 900.0}  # seconds per task
MAX_ROUNDS = 6  # author, its retry, describe, its retry, and room to spare; `map step` ends sooner
ARGS = (
    "-p", "--output-format", "stream-json", "--verbose",
    "--tools", "Read,Grep,Glob,Write,Edit", "--allowedTools", "Read,Grep,Glob,Write(./**),Edit(./**)", "--permission-mode", "dontAsk",
    "--strict-mcp-config", "--disable-slash-commands", "--no-session-persistence",
)  # fmt: skip


def args_for(kind: str, repo: str) -> tuple[str, ...]:
    return (*ARGS, "--model", AUTHOR_MODEL if kind == "author" else DESCRIBE_MODEL, "--add-dir", repo)


def _one(kind: str, prompt: str, out: Path, repo: str, exe: str | None, args: tuple[str, ...] | None) -> str | None:
    """Run one task; None when it finished, else what went wrong (the answer is checked by `map step` either way)."""
    error = None
    for event in agent_runner.run("claude-code", prompt, out, timeout=TIMEOUTS.get(kind, 900.0), exe=exe, args=args or args_for(kind, repo)):
        if "error" in event:
            error = str(event["error"])
    return error


def draw(out_dir: Path, say: Callable[[str], None] = lambda s: print(s, file=sys.stderr, flush=True), exe: str | None = None,
         args: tuple[str, ...] | None = None) -> dict[str, Any]:  # fmt: skip
    """Run the map's tasks until `map step` says done (or stopped). The scan folder must hold a started map
    (`vibesecure scan` or `map start`). Returns the last `map step` result. `exe` and `args` replace the program, for tests only."""
    from vibesecure.l1.fpscan.pipeline import step

    out = out_dir.resolve()
    repo = str(json.loads((out / ".cache" / "scan.json").read_text(encoding="utf-8"))["root"])
    task = json.loads((out / "map-task.json").read_text(encoding="utf-8"))
    for _ in range(MAX_ROUNDS):
        kind, batches = str(task.get("next")), list(task.get("batches") or [])
        if kind not in ("author", "describe") or not batches:
            return task
        model = AUTHOR_MODEL if kind == "author" else DESCRIBE_MODEL
        what = "the architecture" if kind == "author" else f"descriptions, {len(batches)} batch(es)"
        say(f"  map: {what} with Claude Code ({model})...")
        with ThreadPoolExecutor(max_workers=PARALLEL) as pool:
            errors = [e for e in pool.map(lambda b: _one(kind, str(b["minion_prompt"]), out, repo, exe, args), batches) if e]
        if errors:
            say(f"  map: {len(errors)} task(s) ended with an error: {errors[0][:200]}")
            if any(e == "no_agent" or "not logged in" in e.lower() or "/login" in e for e in errors):
                return {"next": "stopped", "reason": errors[0]}
        task = step(str(out))
        (out / "map-task.json").write_text(json.dumps(task, indent=1), encoding="utf-8")
    return task
