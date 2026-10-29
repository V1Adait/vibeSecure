"""lethal-trifecta: outside content, private data and a way out in one model call (no model)."""

from pathlib import Path
from typing import Any

from tests.test_flows import py, ts  # noqa: F401  (fixtures)
from tests.test_l2_checks import G, spec as check_spec
from vibesecure.graph.sqlite_store import SqliteGraphStore
from vibesecure.l1.pipeline import L1Result
from vibesecure.l2.candidates import Candidate
from vibesecure.l2.cooccurrence import run_co_occurrence
from vibesecure.schema.finding import Severity
from vibesecure.schema.graph import NodeType

CHECK = "lethal-trifecta"
SPEC = check_spec(CHECK)


def _names(c: Candidate, key: str) -> list[str]:
    value = c.extra[key]
    assert isinstance(value, list)
    return [str(v) for v in value]


def src(trust: str, content: str = "value", **extra: Any) -> dict[str, Any]:
    return {"from": f"src-{content}-{extra.get('operation', extra.get('kind', ''))}", "trust": trust, "content": content, **extra}


WEB = src("external", "context", operation="http_request", kind="web_content")
REQUEST = src("attacker", "value", kind="request")
ROWS = src("attacker", "context", operation="db_read", kind="stored_data")
DOCS = src("external", "context", operation="vector_query", kind="retrieved_documents")
REPO_TEXT = src("repo", "text")


def build(sources: list[dict[str, Any]], tools: list[dict[str, Any]] | None = None, reaches: list[str] | None = None) -> G:
    g = G()
    record = {
        "segments": [{"segment": "user", "sources": sources, "trusts": sorted({s["trust"] for s in sources}), "max_trust": "attacker"}],
        "tools": [{"id": t["id"], "privilege": "write", "needs_approval": t.get("needs_approval", False), "defences": []} for t in tools or []],
        "output": {"in_function": "f", "reaches": [{"to": f"x#{o}", "operation": o, "path_len": 2} for o in reaches or []]},
    }
    g.node("call", NodeType.LLM_CALL, "ask", operation="llm_call", harness=record)
    for t in tools or []:
        g.node(t["id"], NodeType.TOOL, t["id"].split("#")[0], capabilities=t["caps"])
    return g


def tool(name: str, caps: list[str], needs_approval: bool = False) -> dict[str, Any]:
    return {"id": f"{name}#tool", "caps": caps, "needs_approval": needs_approval}


def run(sources: list[dict[str, Any]], tools: list[dict[str, Any]] | None = None, reaches: list[str] | None = None) -> list[Candidate]:
    return run_co_occurrence(build(sources, tools, reaches).store, Path("."), SPEC).candidates


def test_all_three_present_directly_is_a_definite_critical_finding() -> None:
    (c,) = run([REQUEST, ROWS], reaches=["http_request"])
    assert c.subject == "call" and c.severity == Severity.CRITICAL and c.judge is False and c.confidence == 0.8
    assert "content from outside the app:" in c.detail and "private data: stored_data into user" in c.detail and "a way to send it out: the answer is passed to http_request" in c.detail
    assert set(_names(c, "direct_legs")) == {"outside_content", "private_data", "way_out"} and _names(c, "tool_only_legs") == []


def test_any_missing_leg_means_no_finding() -> None:
    assert run([REQUEST], reaches=["http_request"]) == []  # nothing private
    own_rows = src("repo", "context", operation="db_read", kind="stored_data")  # private, but nobody outside wrote them
    assert run([REPO_TEXT, own_rows], reaches=["http_request"]) == []  # nothing from outside: repo text is nobody's attack
    assert run([REQUEST, ROWS]) == []  # no way out


def test_the_stored_rows_alone_are_both_outside_content_and_private_data() -> None:
    # attacker-controlled stored data (an earlier request wrote it) is untrusted, and a database read is private data
    assert [c.subject for c in run([ROWS], reaches=["http_request"])] == ["call"]


def test_a_tool_can_supply_a_leg_but_then_the_row_goes_to_the_judge() -> None:
    (c,) = run([REQUEST], tools=[tool("read_notes", ["db_read"]), tool("post", ["http_request"])])
    assert c.judge is True and c.confidence == 0.55 and set(_names(c, "tool_only_legs")) == {"private_data", "way_out"}
    assert "tool read_notes can reach db_read" in c.detail and "tool post can reach http_request" in c.detail


def test_a_fetching_tool_brings_outside_content_in_and_can_also_be_the_way_out() -> None:
    (c,) = run([ROWS.copy() | {"trust": "repo"}], tools=[tool("browse", ["http_request"])])  # only repo-trusted rows: the web tool is the outside leg and the way out
    assert set(_names(c, "tool_only_legs")) >= {"outside_content", "way_out"}


def test_a_person_approving_the_outbound_tool_breaks_the_way_out() -> None:
    assert run([REQUEST, ROWS], tools=[tool("post", ["http_request"], needs_approval=True)]) == []
    (c,) = run([REQUEST, ROWS], tools=[tool("post", ["http_request"], needs_approval=True)], reaches=["http_request"])
    way_out = c.detail.split(" | ")[-1]
    assert "the answer is passed to http_request" in way_out and "tool post" not in way_out  # the approved tool is not a way out; the direct route still is


def test_other_kinds_of_private_data_and_of_way_out_count() -> None:
    assert len(run([WEB, DOCS], reaches=["queue"])) == 1  # retrieved documents are private data; a queue message sends data out
    assert len(run([WEB, src("external", "context", operation="file_read", kind="file_content")], reaches=["mcp_client"])) == 1
    assert run([WEB, src("external", "context", operation="http_request", kind="web_content")], reaches=["http_request"]) == []  # a public fetch is not private data


def test_the_stores_per_user_filter_status_is_shown_next_to_the_finding() -> None:
    g = build([REQUEST, ROWS], reaches=["http_request"])
    g.node("src-context-db_read", NodeType.OPERATION, "read", operation="db_read", tenancy={"status": "no_filter_seen"})
    (c,) = run_co_occurrence(g.store, Path("."), SPEC).candidates
    assert "(store no filter seen)" in c.detail


def test_a_call_without_a_record_is_not_considered_and_one_row_comes_per_call() -> None:
    g = G().node("call", NodeType.LLM_CALL, "ask", operation="llm_call")
    assert run_co_occurrence(g.store, Path("."), SPEC).candidates == []
    both = build([REQUEST, ROWS, DOCS], tools=[tool("a", ["http_request"]), tool("b", ["queue"])], reaches=["http_request", "queue"])
    assert len(run_co_occurrence(both.store, Path("."), SPEC).candidates) == 1


def test_the_legs_come_from_the_playbook() -> None:
    legs = SPEC.params["legs"]
    assert isinstance(legs, dict)
    narrowed = SPEC.model_copy(update={"params": {**SPEC.params, "legs": {"way_out": legs["way_out"]}}})
    g = build([REPO_TEXT], reaches=["http_request"])
    assert len(run_co_occurrence(g.store, Path("."), narrowed).candidates) == 1  # one leg declared, one leg present


def test_the_two_app_fixtures_are_not_flagged(ts: tuple[L1Result, SqliteGraphStore], py: tuple[L1Result, SqliteGraphStore]) -> None:  # noqa: F811
    for _, store in (ts, py):
        assert run_co_occurrence(store, Path("."), SPEC).candidates == []  # their tools write or do nothing; neither has a way out
