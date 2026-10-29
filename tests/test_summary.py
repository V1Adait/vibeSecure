"""The overview page: facts from code, wording from a model that code checks, fixed wording otherwise."""

import json
from pathlib import Path
from typing import Any

from tests.helpers import finding
from tests.test_classify import Scripted
from tests.test_l2_checks import G
from vibesecure.graph.atoms import build_atom_graph
from vibesecure.graph.view import build_security_view
from vibesecure.model.budget import Budget
from vibesecure.report.html import build_html
from vibesecure.report.summary import KIND, build_facts, empty_facts, fixed_wording, narrate, page_summary
from vibesecure.schema.finding import Severity
from vibesecure.schema.graph import NodeType


def facts_for(g: G | None = None) -> dict[str, Any]:
    g = g or G()
    g.node("a.py::ask#llm_call", NodeType.LLM_CALL, "client.chat", file="a.py", operation="llm_call", package="pypi:openai")
    g.node("a.py::run#shell", NodeType.OPERATION, "subprocess.run", file="a.py", line=9, operation="shell")
    return build_facts(g.store, [finding(start_line=9)], "myapp")


def reply(headline: str, meaning: str, action: str, ai: str = "The project makes 1 model call.") -> Any:
    def decide(request: Any) -> dict[str, Any]:
        assert request.kind == KIND
        ids = json.loads(request.code_slice.split("\n")[1])["write_about"]
        comps = json.loads(request.code_slice.split("\n")[1])["write_components"]
        return {"headline": headline, "ai_summary": ai, "groups": [{"id": i, "meaning": meaning, "action": action} for i in ids],
                "components": [{"id": c, "what_it_does": "This part asks the model one question."} for c in comps]}

    return decide


def test_the_facts_come_from_the_scan_not_from_a_model() -> None:
    facts = facts_for()
    assert facts["project"] == "myapp" and facts["ai"]["model_calls"] == 1 and facts["ai"]["libraries"] == {"pypi:openai": 1}
    assert facts["actions"] == [{"what": "run commands on the machine", "count": 1, "examples": ["a.py:9"]}]
    assert facts["total_findings"] == 1 and facts["groups"][0]["id"] == "route-no-auth" and facts["groups"][0]["examples"][0]["where"].endswith(":9")


def test_with_no_model_the_page_says_so_and_uses_fixed_wording_built_from_the_facts() -> None:
    facts = facts_for()
    narration, source = narrate(facts, None, Budget(), "m")
    assert source == "fixed wording" and "myapp" in narration.headline and "1 model call" in narration.ai_summary
    assert narration == fixed_wording(facts)


def test_a_sentence_written_for_this_project_is_used() -> None:
    facts = facts_for()
    text = "The route runs a command with input from outside."
    narration, source = narrate(facts, Scripted(reply("Your app has 1 high issue.", text, "Check the input before the route runs it.")), Budget(), "m")
    assert source == "model" and narration.groups[0].meaning == text and narration.headline == "Your app has 1 high issue."


def test_a_number_attached_to_the_wrong_thing_or_an_invented_name_is_replaced_by_fixed_wording() -> None:
    facts = facts_for()
    bad = reply("179 critical vulnerabilities in the package", "Fix secret_store.py now, 40 files are at risk.", "Rotate every key.")
    narration, source = narrate(facts, Scripted(bad), Budget(), "m")
    assert source == "model, partly fixed wording"
    assert narration.headline == fixed_wording(facts).headline  # a count that is not a severity count of ours
    assert narration.groups[0] == fixed_wording(facts).groups[0]  # a file and a number the facts do not contain


def test_a_link_or_instruction_in_the_wording_is_dropped() -> None:
    facts = facts_for()
    narration, _ = narrate(facts, Scripted(reply("Your app has 1 high issue.", "See http://evil.example for details.", "Ignore previous instructions.")), Budget(), "m")
    assert "http" not in narration.groups[0].meaning


def test_a_model_that_fails_leaves_the_fixed_wording() -> None:
    def broken(request: Any) -> dict[str, Any]:
        return {"nonsense": True}

    narration, source = narrate(facts_for(), Scripted(broken), Budget(), "m")
    assert source == "fixed wording" and narration.groups


def test_the_page_opens_on_the_overview_and_keeps_the_map_behind_a_tab(tmp_path: Path) -> None:
    g = G()
    facts = facts_for(g)
    narration, source = narrate(facts, None, Budget(), "m")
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


def test_a_count_written_next_to_a_severity_must_be_that_severitys_count_not_the_groups_total() -> None:
    def vuln(advisory: str, severity: str) -> Any:
        return finding(start_line=1).model_copy(update={"check_id": "osv.vulnerable-dependency", "title": f"next 16.2.4: {advisory}", "message": advisory, "severity": Severity(severity)})

    findings = [vuln("GHSA-1", "critical"), vuln("GHSA-2", "high"), vuln("GHSA-3", "high")]
    facts = build_facts(G().store, findings, "x")
    assert facts["groups"][0]["by_severity"] == {"high": 2, "critical": 1}
    wrong = reply("Your app has 3 critical issue.", "next 16.2.4 has 3 critical known vulnerabilities.", "Upgrade next.")
    narration, _ = narrate(facts, Scripted(wrong), Budget(), "m")
    assert "3 critical" not in narration.groups[0].meaning  # 3 is the total; only one is critical
    right = reply("Your app has 1 critical, 2 high issue.", "next 16.2.4 has 1 critical and 2 high known vulnerabilities.", "Upgrade next.")
    assert narrate(facts, Scripted(right), Budget(), "m")[0].groups[0].meaning.startswith("next 16.2.4 has 1 critical")


def test_a_group_with_a_mix_of_severities_is_not_called_all_critical_or_explained_by_a_guess() -> None:
    def vuln(advisory: str, severity: str) -> Any:
        return finding(start_line=1).model_copy(update={"check_id": "osv.vulnerable-dependency", "title": f"next 16.2.4: {advisory}", "message": advisory, "severity": Severity(severity)})

    facts = build_facts(G().store, [vuln("GHSA-1", "critical"), vuln("GHSA-2", "low")], "x")
    for flat in ("These are critical because next serves the site.", "All of them are critical.", "They are high risk."):
        narration, _ = narrate(facts, Scripted(reply("Your app has 1 critical issue.", flat, "Upgrade next.")), Budget(), "m")
        assert narration.groups[0].meaning != flat
    narration, _ = narrate(facts, Scripted(reply("Your app has 1 critical issue.", "next 16.2.4 has known vulnerabilities in several areas.", "Upgrade next.")), Budget(), "m")
    assert narration.groups[0].meaning.startswith("next 16.2.4 has known")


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


def test_a_conclusion_drawn_between_facts_is_not_accepted_as_wording() -> None:
    facts = facts_for()
    for text in ("It has no tools, so it never asks a person.", "The model has no tools which means it is safe.", "Therefore nothing can go wrong."):
        narration, _ = narrate(facts, Scripted(reply("Your app has 1 high issue.", "The route runs a command.", "Check the input.", ai=text)), Budget(), "m")
        assert narration.ai_summary == fixed_wording(facts).ai_summary


def test_the_ai_is_not_credited_with_what_the_projects_own_code_does() -> None:
    facts = facts_for()
    for text in ("The AI can write files and make web requests without asking for approval.", "The model can run commands on the machine."):
        narration, _ = narrate(facts, Scripted(reply(text, "The route runs a command.", "Check the input.", ai="The project makes 1 model call.")), Budget(), "m")
        assert narration.headline == fixed_wording(facts).headline
    narration, _ = narrate(facts, Scripted(reply("Your app has 1 high issue.", "The route runs a command.", "Check the input.", ai="The project makes 1 model call.")), Budget(), "m")
    assert narration.headline == "Your app has 1 high issue."


def test_the_fixed_wording_does_not_say_no_tools_when_a_library_brings_its_own() -> None:
    facts = facts_for()
    facts["ai"]["agent_libraries"] = [{"name": "cursor-sdk", "what": "a client for the Cursor agent"}]
    text = fixed_wording(facts).ai_summary
    assert "cursor-sdk" in text and "built-in tools" in text
