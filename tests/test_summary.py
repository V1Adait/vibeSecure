"""The overview page: facts from code, wording from a model that code checks, fixed wording otherwise."""

import json
from pathlib import Path
from typing import Any

from tests.helpers import finding
from tests.test_l2_checks import G
from vibesecure.graph.atoms import build_atom_graph
from vibesecure.graph.view import build_security_view
from vibesecure.report.html import build_html
from vibesecure.report.summary import build_facts, empty_facts, fixed_wording, narrate, page_summary
from vibesecure.schema.finding import Severity
from vibesecure.schema.graph import NodeType


def facts_for(g: G | None = None) -> dict[str, Any]:
    g = g or G()
    g.node("a.py::ask#llm_call", NodeType.LLM_CALL, "client.chat", file="a.py", operation="llm_call", package="pypi:openai")
    g.node("a.py::run#shell", NodeType.OPERATION, "subprocess.run", file="a.py", line=9, operation="shell")
    return build_facts(g.store, [finding(start_line=9)], "myapp")


def test_the_facts_come_from_the_scan_not_from_a_model() -> None:
    facts = facts_for()
    assert facts["project"] == "myapp" and facts["ai"]["model_calls"] == 1 and facts["ai"]["libraries"] == {"pypi:openai": 1}
    assert facts["actions"] == [{"what": "run commands on the machine", "count": 1, "examples": ["a.py:9"]}]
    assert facts["total_findings"] == 1 and facts["groups"][0]["id"] == "route-no-auth" and facts["groups"][0]["examples"][0]["where"].endswith(":9")


def test_the_page_uses_fixed_wording_built_from_the_facts() -> None:
    facts = facts_for()
    narration, source = narrate(facts)
    assert source == "fixed wording" and "myapp" in narration.headline and "1 model call" in narration.ai_summary
    assert narration == fixed_wording(facts)


def test_the_page_opens_on_the_overview_and_keeps_the_map_behind_a_tab(tmp_path: Path) -> None:
    g = G()
    facts = facts_for(g)
    narration, source = narrate(facts)
    html = build_html(build_atom_graph(build_security_view(g.store)), "myapp", page_summary(facts, narration, source))
    assert 'id="overview"' in html and 'id="tab-map"' in html and 'id="mapview" hidden' in html and 'id="summary"' in html
    assert "window.vibeMap" in html  # the map draws only when the tab is opened


def test_text_from_the_repo_cannot_close_the_script_or_become_html() -> None:
    facts = empty_facts("x")
    facts["groups"] = [{"id": "c", "title": "</script><img src=x onerror=alert(1)>", "severity": "high", "count": 1, "files": 1, "layer": "l2", "fix_hint": "", "examples": []}]
    g = G()
    html = build_html(build_atom_graph(build_security_view(g.store)), "x", page_summary(facts, fixed_wording(facts), "fixed wording"))
    assert "</script><img" not in html and "\u003c/script\u003e" in html


def test_vulnerable_dependencies_are_grouped_per_package_not_as_one_pile() -> None:
    def vuln(package: str, advisory: str) -> Any:
        f = finding(start_line=1).model_copy(update={"check_id": "osv.vulnerable-dependency", "title": f"{package}: {advisory}", "message": advisory})
        return f

    findings = [vuln("next 16.2.4", "GHSA-1"), vuln("next 16.2.4", "GHSA-2"), vuln("aiohttp 3.13.2", "GHSA-3")]
    facts = build_facts(G().store, findings, "x")
    by_title = {g["title"]: g["count"] for g in facts["groups"]}
    assert by_title == {"next 16.2.4: 2 known vulnerabilities": 2, "aiohttp 3.13.2: 1 known vulnerability": 1}
    assert all(g["fix_hint"].startswith("Upgrade ") for g in facts["groups"])


def test_a_wrapper_that_every_part_calls_is_not_described_by_the_union_of_its_callers() -> None:
    g = G()
    many = [{"from": f"p{i}.py::f#prompt:1", "content": "text", "trust": "repo"} for i in range(20)]
    g.node("lib/x.py::generate#llm_call", NodeType.LLM_CALL, "model.generate", file="lib/x.py", operation="llm_call", package="pypi:openai",
           harness={"segments": [{"segment": "input", "sources": many, "trusts": ["repo", "unknown"]}], "tools": [], "memory": [], "output": {"in_function": "lib/x.py::generate", "reaches": []}, "controls": {}})
    g.node("app/chat.py::ask#llm_call", NodeType.LLM_CALL, "client.chat", file="app/chat.py", operation="llm_call", package="pypi:openai",
           harness={"segments": [{"segment": "user", "sources": [{"from": "app/chat.py::ask#prompt:1", "content": "text", "trust": "attacker"}], "trusts": ["attacker"]}],
                    "tools": [], "memory": [], "output": {"in_function": "app/chat.py::ask", "reaches": [{"to": "x", "operation": "db_write"}]}, "controls": {}})
    facts = build_facts(g.store, [], "x")
    by = {c["id"]: c for c in facts["components"]}
    assert by["lib"]["takes_in"] == [] and facts["shared_helpers"]["calls"] == 1 and facts["shared_helpers"]["examples"] == ["generate"]  # the 20 prompts are not claimed
    assert by["app"]["takes_in"] == ["attacker"] and by["app"]["passes_output_to"] == {"change data in a database": 1}


def test_a_function_that_only_receives_a_callback_is_not_a_tool_the_model_can_call() -> None:
    g = G()
    g.node("a.py::run.cb#tool", NodeType.TOOL, "run.cb", file="a.py", privilege="none", capabilities=[], needs_approval=False)
    g.node("a.py::send#tool", NodeType.TOOL, "send_email", file="a.py", privilege="network", capabilities=["http_request"], needs_approval=False)
    assert [t["name"] for t in build_facts(g.store, [], "x")["tools"]] == ["send_email"]


def test_a_library_that_runs_an_agent_with_its_own_tools_is_named_so_no_tools_is_not_claimed() -> None:
    g = G()
    g.node("pkg:pypi/cursor-sdk", NodeType.PACKAGE, "cursor-sdk", ecosystem="pypi", state="used", summary="cursor-sdk is a client for the Cursor agent.", capabilities=[{"tag": "llm_client"}])
    g.node("pkg:pypi/openai", NodeType.PACKAGE, "openai", ecosystem="pypi", state="used", summary="OpenAI API client.", capabilities=[{"tag": "llm_client"}])
    g.node("a.py::scan#llm_call", NodeType.LLM_CALL, "Agent.prompt", file="a.py", operation="llm_call", package="pypi:cursor-sdk")
    g.node("b.py::chat#llm_call", NodeType.LLM_CALL, "client.chat", file="b.py", operation="llm_call", package="pypi:openai")
    facts = build_facts(g.store, [], "x")
    assert [a["name"] for a in facts["ai"]["agent_libraries"]] == ["cursor-sdk"] and facts["tools"] == []


def test_the_fixed_wording_does_not_say_no_tools_when_a_library_brings_its_own() -> None:
    facts = facts_for()
    facts["ai"]["agent_libraries"] = [{"name": "cursor-sdk", "what": "a client for the Cursor agent"}]
    text = fixed_wording(facts).ai_summary
    assert "cursor-sdk" in text and "built-in tools" in text
