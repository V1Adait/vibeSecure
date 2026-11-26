"""The minion definitions, the launch flags, and the cross-process approval protocol."""

from __future__ import annotations

import json
import threading
from pathlib import Path

from vibesecure.attack.approve import DiskApprover, pending_steps, read_decision, write_decision
from vibesecure.attack.launch import mcp_config, orchestrator_args, write_launch_files
from vibesecure.attack.ledger import Ledger
from vibesecure.attack.minions import MCP_TOOLS, minions
from vibesecure.schema.attack import ActionKind, Approval, AttackMode, AttackScope


def test_minions_use_the_chosen_models_and_only_our_tools() -> None:
    m = minions()
    assert m["prober"]["model"] == "claude-sonnet-4-6"
    assert m["fast-prober"]["model"] == "claude-haiku-5-5"
    assert m["checker"]["model"] == "claude-sonnet-4-6"
    for name in ("prober", "fast-prober"):
        assert m[name]["tools"] == MCP_TOOLS  # no shell, no network — only our gated action/recording tools
    assert m["checker"]["tools"] == [f"mcp__vibesecure-attack__{t}" for t in ("get_coverage", "get_map", "get_routes", "get_findings", "get_memory")]  # read-only
    for agent in m.values():
        assert all(t.startswith("mcp__vibesecure-attack__") for t in agent["tools"])  # type: ignore[union-attr,attr-defined]


def test_launch_files_point_claude_at_our_server(tmp_path: Path) -> None:
    mcp_path, agents_path = write_launch_files(tmp_path, ["python", "-m", "vibesecure", "attack-serve", str(tmp_path)])
    cfg = json.loads(mcp_path.read_text(encoding="utf-8"))
    assert cfg["mcpServers"]["vibesecure-attack"]["command"] == "python"
    assert "attack-serve" in cfg["mcpServers"]["vibesecure-attack"]["args"]
    assert "prober" in json.loads(agents_path.read_text(encoding="utf-8"))


def test_orchestrator_args_pin_opus_and_lock_tools_down(tmp_path: Path) -> None:
    args = orchestrator_args(tmp_path / "mcp.json", tmp_path / "agents.json")
    assert args[args.index("--model") + 1] == "claude-opus-4-6"
    assert "--restricted" in args and "--strict-mcp-config" in args
    assert "Task" in args  # may delegate to minions
    assert "mcp__vibesecure-attack__http_request" in args  # may use our gated tools
    assert "--dangerously-skip-permissions" not in args  # never


def test_mcp_config_shape() -> None:
    cfg = mcp_config(["srv", "a", "b"])
    assert cfg == {"mcpServers": {"vibesecure-attack": {"command": "srv", "args": ["a", "b"]}}}


def test_decision_round_trip(tmp_path: Path) -> None:
    assert read_decision(tmp_path, "s1") is None
    write_decision(tmp_path, "s1", True)
    assert read_decision(tmp_path, "s1") is True
    write_decision(tmp_path, "s2", False)
    assert read_decision(tmp_path, "s2") is False


def test_pending_steps_lists_only_undecided_pending(tmp_path: Path) -> None:
    led = Ledger.create(tmp_path, target_url="http://127.0.0.1", scope=AttackScope.REPO, mode=AttackMode.MANUAL)
    a = led.add(ActionKind.REQUEST, "x", "GET /x", approval=Approval.PENDING)
    b = led.add(ActionKind.REQUEST, "y", "GET /y", approval=Approval.PENDING)
    led.add(ActionKind.REQUEST, "z", "GET /z", approval=Approval.APPROVED)  # already decided inline
    write_decision(tmp_path, b.id, True)  # b now has a decision
    waiting = pending_steps(led.run, tmp_path)
    assert [s.id for s in waiting] == [a.id]


def test_disk_approver_returns_the_decision_when_it_appears(tmp_path: Path) -> None:
    led = Ledger.create(tmp_path, target_url="http://127.0.0.1", scope=AttackScope.REPO, mode=AttackMode.MANUAL)
    step = led.add(ActionKind.REQUEST, "x", "GET /x")
    threading.Timer(0.2, lambda: write_decision(tmp_path, step.id, True)).start()
    assert DiskApprover(tmp_path, timeout=5, poll=0.05)(step) is True


def test_disk_approver_fails_closed_on_timeout(tmp_path: Path) -> None:
    led = Ledger.create(tmp_path, target_url="http://127.0.0.1", scope=AttackScope.REPO, mode=AttackMode.MANUAL)
    step = led.add(ActionKind.REQUEST, "x", "GET /x")
    assert DiskApprover(tmp_path, timeout=0.3, poll=0.05)(step) is False  # no decision -> rejected
