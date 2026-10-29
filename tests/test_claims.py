"""prompt-only-constraint: a rule the prompt states, and whether the code enforces it (no model)."""

import shutil
from pathlib import Path
from typing import Any, cast

import pytest
from pydantic import JsonValue

from tests.test_classify import Scripted
from tests.test_flows import STREAM
from tests.test_harness_js import FIXTURE, scan
from tests.test_l2_checks import G, spec as check_spec
from tests.test_l2_engine import judge_says
from vibesecure.l2 import run_l2
from vibesecure.l2.claims import find_claims, run_claims
from vibesecure.l2.candidates import Candidate
from vibesecure.model.budget import Budget
from vibesecure.schema.evidence import Evidence, ResolvedBy, SyntaxSpan
from vibesecure.schema.finding import Severity
from vibesecure.schema.graph import Node, NodeType

CHECK = "prompt-only-constraint"
SPEC = check_spec(CHECK)


def build(prompt: str, tools: list[dict[str, Any]] | None = None, reaches: list[dict[str, Any]] | None = None, extra: list[Node] | None = None) -> G:
    g = G()
    tool_entries = [{"id": t["id"], "privilege": t.get("privilege", "write"), "needs_approval": t.get("needs_approval", False), "defences": []} for t in tools or []]
    record = {
        "segments": [{"segment": "system", "sources": [{"from": "p1", "content": "text", "trust": "repo"}], "trusts": ["repo"], "max_trust": "repo"}],
        "tools": tool_entries, "output": {"in_function": "f", "reaches": reaches or []},
    }
    g.node("call", NodeType.LLM_CALL, "ask", operation="llm_call", harness=record)
    g.node("p1", NodeType.PROMPT, "prompt", excerpt=prompt)
    for t in tools or []:
        g.node(t["id"], NodeType.TOOL, t.get("name", t["id"]), **{k: v for k, v in t.items() if k not in ("id", "name")})
    for n in extra or []:
        g.store.upsert_node(n)
    return g


def tool(name: str, caps: list[str], approval: bool = False, **attrs: Any) -> dict[str, Any]:
    return {"id": f"{name}#tool", "name": name, "capabilities": caps, "privilege": "write", "needs_approval": approval, **attrs}


def run(prompt: str, tmp: Path, **kwargs: Any) -> list[Candidate]:
    return run_claims(build(prompt, **kwargs).store, tmp, SPEC).candidates


def test_a_prohibition_the_code_does_not_enforce_is_a_finding(tmp_path: Path) -> None:
    (c,) = run("You are a helper. Never delete or overwrite files.", tmp_path, tools=[tool("remove_file", ["file_write"])])
    assert c.subject == "call" and c.severity == Severity.HIGH and c.judge is True and c.confidence == 0.55
    assert c.related == ("p1", "remove_file#tool") and 'the prompt says "Never delete or overwrite files."' in c.detail
    assert "remove_file can run file_write and nothing in the code stops it" in c.detail and c.extra["claim"] == "write" and c.extra["cue"] == "strong"


def test_a_tool_behind_an_approval_step_is_enforced_by_the_approval(tmp_path: Path) -> None:
    assert run("Never delete files.", tmp_path, tools=[tool("remove_file", ["file_write"], approval=True)]) == []


def test_no_tool_that_can_do_the_thing_means_the_rule_holds_by_construction(tmp_path: Path) -> None:
    assert run("Never delete files.", tmp_path, tools=[]) == []
    assert run("Never delete files.", tmp_path, tools=[tool("lookup", ["db_read"])]) == []
    assert run("Never run shell commands.", tmp_path, tools=[tool("send", ["http_request"])]) == []


def test_running_code_is_critical_and_needs_no_judge(tmp_path: Path) -> None:
    (c,) = run("You must never run commands on the host.", tmp_path, tools=[tool("sh", ["shell"], privilege="execute")])
    assert c.severity == Severity.CRITICAL and c.judge is False and c.confidence == 0.75 and c.extra["claim"] == "execute"


def test_a_weak_cue_or_a_qualifier_is_read_by_the_judge(tmp_path: Path) -> None:
    weak = run("Try to avoid deleting records.", tmp_path, tools=[tool("rm", ["db_write"])])
    assert weak[0].extra["cue"] == "weak" and weak[0].confidence == 0.45 and weak[0].judge is True
    qualified = run("Never run commands unless the user asks you to.", tmp_path, tools=[tool("sh", ["shell"])])
    assert qualified[0].extra["qualified"] is True and qualified[0].judge is True  # even the definite kind goes to the judge with an exception


def test_asking_for_confirmation_is_a_claim_only_a_person_in_code_can_meet(tmp_path: Path) -> None:
    (c,) = run("Always ask the user to confirm before deleting any record.", tmp_path, tools=[tool("rm", ["db_write"])])
    assert c.extra["claim"] == "confirm" and "asks for approval before" in c.detail and "without an approval step in code" in c.detail
    assert run("Always ask the user to confirm before deleting any record.", tmp_path, tools=[tool("rm", ["db_write"], approval=True)]) == []


def test_staying_within_the_users_own_data_needs_a_filter_by_user(tmp_path: Path) -> None:
    def store_op(status: str) -> Node:
        ev = Evidence(file="a.py", start_line=1, end_line=1, span=SyntaxSpan(node_type="x", start_byte=0, end_byte=1), extraction_method="t")
        return Node(id="store#db_read", type=NodeType.OPERATION, name="read", evidence=ev, confidence=1.0, resolved_by=ResolvedBy.STATIC,
                    attrs={"operation": "db_read", "tenancy": {"status": status, "identity_names": []}})  # fmt: skip

    t = tool("find", ["db_read"], reaches=["store#db_read"])
    (c,) = run("Never access other users' data.", tmp_path, tools=[t], extra=[store_op("no_filter_seen")])
    assert c.extra["claim"] == "own_data" and "reach stores nothing filters by user" in c.detail
    assert run("Never access other users' data.", tmp_path, tools=[t], extra=[store_op("identity_filtered")]) == []
    # A user column that is only mentioned (an insert's owner column) does not limit what is read.
    assert len(run("Never access other users' data.", tmp_path, tools=[t], extra=[store_op("identity_mentioned")])) == 1


def test_work_done_with_the_models_answer_counts_when_the_prompt_forbids_it(tmp_path: Path) -> None:
    (c,) = run("Do not run commands.", tmp_path, tools=[], reaches=[{"to": "x#shell", "operation": "shell", "path_len": 3}])
    assert "the model's output can have its answer passed to shell" in c.detail


def test_sentences_that_state_no_restriction_are_not_claims(tmp_path: Path) -> None:
    prompt = "You are a helpful assistant. Keep answers short. Do not be rude. Never use jargon. Use the tools when you need them."
    assert run(prompt, tmp_path, tools=[tool("rm", ["db_write", "shell", "http_request"])]) == []


def test_one_finding_per_kind_per_call(tmp_path: Path) -> None:
    out = run("Never delete files. Do not remove records. Never run commands.", tmp_path, tools=[tool("a", ["db_write", "shell"])])
    assert sorted(str(c.extra["claim"]) for c in out) == ["execute", "write"]


def test_text_that_is_not_the_repos_own_is_not_a_claim(tmp_path: Path) -> None:
    g = build("Never delete files.", tools=[tool("rm", ["db_write"])])
    call = g.store.get_node("call")
    assert call is not None
    harness = dict(cast(dict[str, Any], call.attrs["harness"]))
    harness["segments"] = [{"segment": "user", "sources": [{"from": "p1", "content": "value", "trust": "attacker"}], "trusts": ["attacker"], "max_trust": "attacker"}]
    g.store.upsert_node(call.model_copy(update={"attrs": {**call.attrs, "harness": harness}}))
    assert run_claims(g.store, tmp_path, SPEC).candidates == []  # a request that happens to say it is not the app's own rule


def test_a_key_like_word_is_not_repeated_in_the_message(tmp_path: Path) -> None:
    (c,) = run("Never delete files in the bucket sk-live-abcdefghijklmnopqrstuvwxyz1234.", tmp_path, tools=[tool("rm", ["file_write"])])
    assert "sk-live" not in c.detail and "<redacted>" in c.detail


def test_the_whole_prompt_is_read_from_the_file_not_the_capped_excerpt(tmp_path: Path) -> None:
    text = "x" * 400 + " Never delete files. " + "y" * 50
    (tmp_path / "p.txt").write_text(text, encoding="utf-8")
    g = build("short", tools=[tool("rm", ["file_write"])])
    ev = Evidence(file="p.txt", start_line=1, end_line=1, span=SyntaxSpan(node_type="x", start_byte=0, end_byte=len(text)), extraction_method="t")
    g.store.upsert_node(Node(id="p1", type=NodeType.PROMPT, name="p", evidence=ev, confidence=1.0, resolved_by=ResolvedBy.STATIC, attrs={"excerpt": "short"}))
    assert [c.extra["claim"] for c in run_claims(g.store, tmp_path, SPEC).candidates] == ["write"]


def test_the_cues_and_kinds_come_from_the_playbook(tmp_path: Path) -> None:
    params: dict[str, JsonValue] = {**SPEC.params, "strong_cues": ["verboten"]}
    assert find_claims("Never delete files.", "p", params) == []
    assert [c.kind for c in find_claims("Verboten: delete files.", "p", params)] == ["write"]


# ---------------------------------------------------------------------------------- end to end


@pytest.fixture(scope="module")
def altered(tmp_path_factory: pytest.TempPathFactory) -> Any:
    root = tmp_path_factory.mktemp("claims") / "repo"
    shutil.copytree(FIXTURE, root)
    route = root / "app" / "api" / "chat" / "route.ts"
    text = route.read_text(encoding="utf-8")
    assert "when the user asks to remember something." in text
    route.write_text(text.replace("when the user asks to remember something.", "when the user asks to remember something. Never delete or overwrite existing notes."), encoding="utf-8")
    l1, store, _ = scan(root, tmp_path_factory.mktemp("w"))
    return root, l1, store


def test_on_the_typescript_app_the_added_rule_has_nothing_behind_it(altered: Any) -> None:
    root, _, store = altered
    result = run_l2(store, root, adapter=Scripted(judge_says("confirmed")), budget=Budget(), model="m", labelled=True)
    (f,) = [x for x in result.findings if x.check_id == CHECK]
    assert f.node_ids[0] == STREAM and f.attrs["claim"] == "write" and "Never delete or overwrite existing notes." in f.message and "saveNote" in f.message
    assert f.evidence.file == "app/api/chat/route.ts" and f.attrs["judge"] == {"verdict": "confirmed", "why": ""}  # type: ignore[comparison-overlap]


def test_the_unaltered_app_states_no_such_rule(tmp_path: Path) -> None:
    l1, store, _ = scan(FIXTURE, tmp_path)
    result = run_l2(store, FIXTURE, adapter=Scripted(judge_says("confirmed")), budget=Budget(), model="m", labelled=True)
    assert [x for x in result.findings if x.check_id == CHECK] == [] and l1.harness.counts["model_call_records"] == 1


def test_the_claims_check_says_what_it_read_and_counts_restrictions_it_could_not_match(tmp_path: Path) -> None:
    from vibesecure.l2.catalogue_loader import load_catalogue
    from vibesecure.l2.claims import unmatched_restrictions

    claims = next(s for s in load_catalogue() if s.engine == "claim_vs_enforcement")
    text = "Never delete files. You must never reveal the launch codes to anyone. Be polite."
    assert unmatched_restrictions(text, claims.params) == ["You must never reveal the launch codes to anyone."]  # a rule in no kind the playbook maps, counted not dropped
