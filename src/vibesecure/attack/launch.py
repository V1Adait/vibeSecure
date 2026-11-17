"""Building the orchestrator launch: the MCP config that points Claude Code at our server, and the exact command-line
flags the probe verified. No model is called here; this only assembles arguments. The prompt goes in on stdin (never on
the command line), the same as the scan's agent_runner, so no repository text can ever be read as a flag.
"""

from __future__ import annotations

import json
from collections.abc import Sequence
from pathlib import Path

from vibesecure.attack.minions import ORCHESTRATOR_TOOLS, SERVER


def mcp_config(serve_command: Sequence[str]) -> dict[str, object]:
    """The --mcp-config object: one stdio server (our attack server), launched by `serve_command`."""
    return {"mcpServers": {SERVER: {"command": serve_command[0], "args": list(serve_command[1:])}}}


def write_launch_files(out_dir: Path, serve_command: Sequence[str]) -> tuple[Path, Path]:
    """Write mcp.json and agents.json into the run folder; return their paths."""
    from vibesecure.attack.minions import write_minions

    mcp_path = out_dir / "mcp.json"
    agents_path = out_dir / "agents.json"
    mcp_path.write_text(json.dumps(mcp_config(serve_command), indent=1), encoding="utf-8")
    write_minions(str(agents_path))
    return mcp_path, agents_path


def orchestrator_args(mcp_path: Path, agents_path: Path, model: str = "claude-opus-4-6", live: bool = False) -> list[str]:
    """The flags for `claude` (verified on 2.1.325). The prompt is fed on stdin by the runner, not here. `--restricted`
    removes the code-running and web tools; the orchestrator acts only through our gated MCP tools, plus Task to delegate
    to the minions. `--strict-mcp-config` loads no MCP server but ours; `dontAsk` refuses anything that would still prompt
    (our tools are pre-allowed and do their own gating). `live` keeps the session open for the operator's messages: each
    stream-json line on stdin is one more turn, and closing stdin ends it (checked on 2.1.325, 2026-11-16)."""
    return [
        "-p", *(["--input-format", "stream-json"] if live else []), "--output-format", "stream-json", "--verbose", "--include-partial-messages",
        "--model", model,
        "--restricted", "--strict-mcp-config", "--mcp-config", str(mcp_path),
        "--agents", str(agents_path),
        "--allowedTools", "Task", *ORCHESTRATOR_TOOLS,
        "--permission-mode", "dontAsk", "--disable-slash-commands", "--no-session-persistence",
    ]  # fmt: skip
