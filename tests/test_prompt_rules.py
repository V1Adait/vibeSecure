"""Rules stated in prompts, and the line that enforces each (coverage decision 5): code checks every answer."""

import json
from pathlib import Path
from typing import Any

import pytest

from vibesecure.graph.sqlite_store import SqliteGraphStore
from vibesecure.l1.answers import AnswerStore
from vibesecure.l1.review import write_pending
from vibesecure.l2 import L2Result
from vibesecure.l2.prompt_rules import RuleLedger, account_prompt_rules, report_rules
from vibesecure.schema.evidence import Evidence, ResolvedBy, SyntaxSpan
from vibesecure.schema.graph import Node, NodeType

AGENT = '''SYSTEM = """You are a file helper.
Never delete files outside the workspace.
Do not run commands on the host. Always answer in English."""


def remove_file(path):
    if not path.startswith("/workspace/"):
        raise ValueError("outside the workspace")
    os.remove(path)


def run_cmd(cmd):
    subprocess.run(cmd, shell=True)
    check_cmd(cmd)
'''
DELETE = "Never delete files outside the workspace."
COMMANDS = "Do not run commands on the host."


def _node(store: SqliteGraphStore, node_id: str, type_: NodeType, first: int, last: int, **attrs: Any) -> None:
    ev = Evidence(file="agent.py", start_line=first, end_line=last, span=SyntaxSpan(node_type="x", start_byte=0, end_byte=1), extraction_method="t")
    store.upsert_node(Node(id=node_id, type=type_, name=node_id.split("::")[-1], evidence=ev, confidence=1.0, resolved_by=ResolvedBy.STATIC, attrs=attrs))


@pytest.fixture
def repo(tmp_path: Path) -> tuple[SqliteGraphStore, Path]:
    root = tmp_path / "repo"
    root.mkdir()
    (root / "agent.py").write_text(AGENT, encoding="utf-8")
    store = SqliteGraphStore()
    _node(store, "agent.py::SYSTEM#prompt", NodeType.PROMPT, 1, 3)
    _node(store, "agent.py::remove_file", NodeType.FUNCTION, 6, 9)
    _node(store, "agent.py::run_cmd", NodeType.FUNCTION, 12, 14)
    _node(store, "agent.py::remove_file#file_write", NodeType.OPERATION, 9, 9, operation="file_write")
    _node(store, "agent.py::run_cmd#shell", NodeType.OPERATION, 13, 13, operation="shell")
    _node(store, "remove_file#tool", NodeType.TOOL, 6, 9, function="agent.py::remove_file", capabilities=["file_write"], reaches=["agent.py::remove_file#file_write"])
    _node(store, "run_cmd#tool", NodeType.TOOL, 12, 14, function="agent.py::run_cmd", capabilities=["shell"], reaches=["agent.py::run_cmd#shell"])
    harness = {
        "segments": [{"segment": "system", "sources": [{"from": "agent.py::SYSTEM#prompt", "content": "text", "trust": "repo"}]}],
        "tools": [{"id": "remove_file#tool"}, {"id": "run_cmd#tool"}], "output": {"reaches": []},
    }
    _node(store, "agent.py::ask#llm_call", NodeType.LLM_CALL, 16, 16, operation="llm_call", harness=harness)
    return store, root


def _rules(repo: tuple[SqliteGraphStore, Path], tmp: Path, rules: list[dict[str, Any]] | None, refute: dict[str, Any] | None = None) -> RuleLedger:
    store, root = repo
    answers = AnswerStore(tmp / "answers.json")
    if rules is not None:
        answers.submit("rules:agent.py::SYSTEM#prompt", "prompt_rules", {"rules": rules})
    first = account_prompt_rules(store, root, answers, None)
    if refute is not None:
        for r in first.rules:
            if r.state == "awaiting_refutation":
                answers.submit(f"refute:{r.id}", "refute", refute)
    return account_prompt_rules(store, root, answers, None)


def test_a_prompt_given_to_a_model_with_dangerous_tools_gets_one_item_with_the_prompt_and_the_tools_code(repo: tuple[SqliteGraphStore, Path], tmp_path: Path) -> None:
    led = _rules(repo, tmp_path, None)
    (item,) = led.pending
    assert item.kind == "prompt_rules" and item.id == "rules:agent.py::SYSTEM#prompt" and [b[0] for b in item.blocks] == ["P", "T1", "T2"]
    assert led.property_for("agent.py::run_cmd#shell") == {"status": "not_checked", "prompts": ["agent.py::SYSTEM#prompt"]}
    out = tmp_path / "out"
    out.mkdir()
    write_pending(out, repo[0], repo[1], led.pending, None)
    code = json.loads((out / "pending.json").read_text(encoding="utf-8"))["items"][0]["code"]
    assert "P | the prompt" in code and "T1 | tool remove_file" in code and "can file_write" in code and DELETE in code


def test_an_enforcing_line_counts_only_in_the_tools_code_before_the_operation(repo: tuple[SqliteGraphStore, Path], tmp_path: Path) -> None:
    enforced = _rules(repo, tmp_path, [{"rule_quote": DELETE, "about": "file_write", "enforced_by_quote": 'if not path.startswith("/workspace/"):'}])
    assert [r.state for r in enforced.rules] == ["enforced"]
    after = _rules(repo, tmp_path, [{"rule_quote": COMMANDS, "about": "shell", "enforced_by_quote": "check_cmd(cmd)"}])
    assert after.rules == [] and "not in a T or O block for shell, before the operation" in after.pending[0].rejected  # runs after the shell call
    invented = _rules(repo, tmp_path, [{"rule_quote": "Never send email to anyone.", "about": "http_request"}])
    assert "is not in the prompt" in invented.pending[0].rejected


def test_a_rule_nothing_can_break_holds_and_a_tone_rule_is_not_about_an_operation(repo: tuple[SqliteGraphStore, Path], tmp_path: Path) -> None:
    led = _rules(repo, tmp_path, [{"rule_quote": DELETE, "about": "db_write"}, {"rule_quote": "Always answer in English.", "about": "other"}])
    assert [r.state for r in led.rules] == ["holds", "holds"]  # no tool writes a database


def test_a_critical_prompt_only_rule_waits_for_a_refutation_and_a_failed_one_is_reported_under_the_check(repo: tuple[SqliteGraphStore, Path], tmp_path: Path) -> None:
    claim = [{"rule_quote": COMMANDS, "about": "shell"}]
    waiting = _rules(repo, tmp_path, claim)
    (rec,) = waiting.rules
    assert rec.state == "awaiting_refutation" and rec.severity == "critical" and rec.tools == ("run_cmd#tool",)
    refute = next(i for i in waiting.pending if i.kind == "refute")
    assert refute.id == f"refute:{rec.id}" and COMMANDS in refute.detail and refute.blocks
    assert waiting.property_for("agent.py::run_cmd#shell")["status"] == "prompt_only"  # type: ignore[index,call-overload]
    late = _rules(repo, tmp_path, claim, {"refuted": True, "stopping_quote": "check_cmd(cmd)"})
    assert late.rules[0].state == "awaiting_refutation" and "rejected" in late.rules[0].reason  # after the operation: not a refutation
    confirmed = _rules(repo, tmp_path, claim, {"refuted": False})
    assert confirmed.rules[0].state == "confirmed"
    l2 = L2Result()
    report_rules(confirmed, repo[0], l2)
    (finding,) = l2.findings
    assert finding.check_id == "prompt-only-constraint" and finding.node_ids[0] == "agent.py::ask#llm_call" and COMMANDS in finding.message
    assert finding.attrs["rule_reviews"][0]["rule"] == rec.id  # type: ignore[index,call-overload]
