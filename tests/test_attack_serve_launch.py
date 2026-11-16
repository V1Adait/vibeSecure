"""The command the orchestrator is told to launch really starts our gated tool server.

A wrong subcommand here made Claude Code report CONNECTION_CLOSED and the red team had no tools (2026-11-16). This runs
the exact command from the MCP config Claude Code is handed and lists the tools over stdio. No model, no network.
"""

from __future__ import annotations

import asyncio
import json
from pathlib import Path

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

from vibesecure.attack.launch import write_launch_files
from vibesecure.attack.ledger import Ledger
from vibesecure.attack.minions import SERVER
from vibesecure.attack.runner import _serve_command
from vibesecure.schema.attack import AttackMode, AttackScope


async def _list_tools(command: str, args: list[str]) -> set[str]:
    async with stdio_client(StdioServerParameters(command=command, args=args)) as (read, write), ClientSession(read, write) as session:
        await session.initialize()
        return {t.name for t in (await session.list_tools()).tools}


def test_the_launched_serve_command_hosts_the_gated_tools(tmp_path: Path) -> None:
    out = tmp_path / "run"
    Ledger.create(out, target_url="http://127.0.0.1:9", scope=AttackScope.REPO, mode=AttackMode.AUTO)
    mcp_path, _ = write_launch_files(out, _serve_command(out, tmp_path, None))
    spec = json.loads(mcp_path.read_text(encoding="utf-8"))["mcpServers"][SERVER]
    names = asyncio.run(asyncio.wait_for(_list_tools(spec["command"], spec["args"]), timeout=60))
    assert {"run_script", "http_request", "record_outcome", "set_coverage", "set_scope", "get_map"} <= names
