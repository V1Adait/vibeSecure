"""Run the user's own coding agent in its non-interactive mode to answer a chat question, read-only, and stream the reply.

Decided 2026-10-30: an agent gets an adapter here only if it has a documented read-only mode that was checked on the
person's installed version. Today that is Claude Code. The prompt goes in on standard input, never on the command line, so
text from a scanned repository can never be read as a command (on Windows a command-line argument to a .cmd shim can be).
The agent runs inside the scan's output folder, with the file-reading tools only and no MCP servers, and it never sees the
OpenRouter key. It is killed after a time limit.
"""

import json
import os
import shutil
import subprocess
import threading
from collections.abc import Generator, Sequence
from pathlib import Path
from typing import Any

TIMEOUT_SECONDS = 180
SCRUBBED_ENV = ("OPENROUTER_API_KEY",)  # the agent is the user's, but it does not need our model key
ERROR_TAIL = 300  # characters of the agent's own error text shown to the person
USAGE_KEYS = ("input_tokens", "output_tokens", "cache_read_input_tokens", "cache_creation_input_tokens")


class ClaudeCode:
    name = "claude-code"
    label = "Claude Code"
    binary = "claude"
    # --tools limits what exists (not just what is auto-approved); --permission-mode dontAsk refuses anything that would
    # still ask; --strict-mcp-config with no --mcp-config loads no MCP server. Checked on 2.1.310: the session lists only
    # Glob, Grep and Read, and an attempt to create a file was refused. --bare is not used: it ignores the person's login.
    args = (
        "-p", "--output-format", "stream-json", "--verbose", "--include-partial-messages",
        "--tools", "Read,Grep,Glob", "--allowedTools", "Read,Grep,Glob", "--permission-mode", "dontAsk",
        "--strict-mcp-config", "--disable-slash-commands", "--no-session-persistence",
    )  # fmt: skip

    def parse(self, line: str) -> dict[str, Any] | None:
        """One line of the agent's output as {"delta": text}, {"final": text, ...}, {"error": why}, or None to skip it."""
        try:
            e = json.loads(line)
        except ValueError:
            return None
        if not isinstance(e, dict):
            return None
        if e.get("type") == "stream_event":
            delta = (e.get("event") or {}).get("delta") or {}
            if delta.get("type") == "text_delta" and delta.get("text"):
                return {"delta": str(delta["text"])}
        elif e.get("type") == "assistant":
            # a whole assistant message: the tools it starts, as a line of what the agent is doing, and what it cost
            raw = e.get("message")
            message: dict[str, Any] = raw if isinstance(raw, dict) else {}
            calls = [c for c in message.get("content") or [] if isinstance(c, dict) and c.get("type") == "tool_use"]
            steps = [s for s in (_step(c) for c in calls) if s]
            out: dict[str, Any] = {}
            if steps:
                out["progress"] = "; ".join(steps)
            usage = message.get("usage")
            if isinstance(usage, dict):
                # one message can arrive as several events with the same id and usage: the reader counts each id once
                out["usage"] = {
                    "message": str(message.get("id") or ""), "parent": e.get("parent_tool_use_id"), "model": message.get("model"),
                    **{k: int(usage.get(k) or 0) for k in USAGE_KEYS},
                    # a subagent started in this message: its id (the parent of its own messages), type and task
                    "started": [{"id": c.get("id"), "type": (c.get("input") or {}).get("subagent_type"), "task": str((c.get("input") or {}).get("description") or "")[:120]}
                                for c in calls if c.get("name") in ("Agent", "Task")],
                }  # fmt: skip
            return out or None
        elif e.get("type") == "result":
            text = str(e.get("result") or "")
            usage = e.get("usage") or {}
            if e.get("is_error") or text.startswith("API Error"):
                return {"error": text[:ERROR_TAIL] or "the agent reported an error"}
            return {
                "final": text, "cost_usd": e.get("total_cost_usd"), "turns": e.get("num_turns"),
                "input_tokens": usage.get("input_tokens"), "output_tokens": usage.get("output_tokens"),
                "cache_read_tokens": usage.get("cache_read_input_tokens"), "cache_write_tokens": usage.get("cache_creation_input_tokens"),
            }  # fmt: skip
        return None


def _step(call: dict[str, Any]) -> str:
    """One tool call in words, e.g. "Reading src/app.py"."""
    args = call.get("input") or {}
    if not isinstance(args, dict):
        args = {}
    name = str(call.get("name") or "")
    target = str(args.get("file_path") or args.get("pattern") or args.get("path") or "")[:120]
    word = {"Read": "Reading", "Grep": "Searching for", "Glob": "Looking for files"}.get(name, name)
    return f"{word} {target}".strip() if word else ""


AGENTS = {ClaudeCode.name: ClaudeCode()}


def available(name: str) -> bool:
    agent = AGENTS.get(name)
    return agent is not None and shutil.which(agent.binary) is not None


def run(
    name: str, prompt: str, cwd: Path, timeout: float = TIMEOUT_SECONDS, exe: str | None = None, args: Sequence[str] | None = None,
    progress: bool = False, stop: threading.Event | None = None, usage: bool = False, model: str | None = None,
) -> Generator[dict[str, Any]]:
    """Events: {"delta"} (and {"progress"}, a line on what the agent is doing, and {"usage"}, the tokens of one message,
    when asked for), then one of {"final"} or {"error"}. Never raises. Setting `stop` ends the agent. `model` picks the
    agent's model (the red team's conversations); otherwise the agent's own default. `exe` and `args` replace the
    program, for tests only."""
    agent = AGENTS.get(name)
    path = exe or (shutil.which(agent.binary) if agent else None)
    if agent is None or path is None:
        yield {"error": "no_agent"}
        return
    env = {k: v for k, v in os.environ.items() if k not in SCRUBBED_ENV}
    try:
        proc = subprocess.Popen(
            [path, *(args if args is not None else agent.args), *(["--model", model] if model else [])], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            cwd=cwd, env=env, encoding="utf-8", errors="replace",
        )  # fmt: skip
    except OSError as exc:
        yield {"error": f"could not start {agent.label}: {exc.__class__.__name__}"}
        return

    def feed() -> None:
        try:
            assert proc.stdin is not None
            proc.stdin.write(prompt)
            proc.stdin.close()
        except (OSError, ValueError):
            pass  # the agent exited before reading; its output says why

    timer = threading.Timer(timeout, proc.kill)
    timer.start()
    threading.Thread(target=feed, daemon=True).start()
    if stop is not None:

        def watch() -> None:
            if stop.wait(timeout) and proc.poll() is None:
                proc.kill()

        threading.Thread(target=watch, daemon=True).start()
    outcome: dict[str, Any] | None = None
    tail: list[str] = []
    try:
        assert proc.stdout is not None
        for line in proc.stdout:
            event = agent.parse(line)
            if event is None:
                if line.strip() and not line.lstrip().startswith("{"):
                    tail.append(line.strip())  # plain text from the program itself, e.g. a start-up error
                continue
            if "delta" in event:
                yield event
            elif "progress" in event or "usage" in event:
                if progress and "progress" in event:
                    yield {"progress": event["progress"]}
                if usage and "usage" in event:
                    yield {"usage": event["usage"]}
            else:
                outcome = event
    finally:
        timer.cancel()
        if proc.poll() is None:
            proc.kill()
        proc.wait()
    if outcome is None:
        outcome = {"error": ("; ".join(tail)[-ERROR_TAIL:] or f"{agent.label} stopped without an answer") if proc.returncode else f"{agent.label} stopped without an answer"}
    yield outcome
