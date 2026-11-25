"""Posture's threat model: routes, the review's sinks and checked paths by code, and the agent's boundaries and inputs
kept only with quotes code finds."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from vibesecure.improve import threat_model
from vibesecure.l2.verify import Repo as QuoteRepo
from vibesecure.schema.evidence import Evidence, SyntaxSpan
from vibesecure.schema.finding import Finding, FixType, Layer, Severity, stable_finding_id


def _review_finding() -> Finding:
    ev = Evidence(file="api.py", start_line=4, end_line=4, span=SyntaxSpan(node_type="text_range", start_col=1, end_col=2), extraction_method="t")
    path = [{"file": "api.py", "line": 2, "quote": "q = request.args['q']", "note": "untrusted"},
            {"file": "api.py", "line": 4, "quote": "cur.execute('select ' + q)", "note": "sink"}]  # fmt: skip
    return Finding(id=stable_finding_id("review.a05", "api.py", ["x"]), check_id="review.a05", layer=Layer.L2, severity=Severity.HIGH,
                   confidence=0.8, title="SQL injection in search", message="m", source_tool="claude-code", evidence=ev, node_ids=["x"],
                   fix_type=FixType.GENERATED, attrs={"owasp": ["A05"], "path": path})  # type: ignore[dict-item]  # fmt: skip


def _out(tmp_path: Path, review_done: bool) -> tuple[Path, dict[str, Any]]:
    out = tmp_path / "out"
    (out / "review").mkdir(parents=True)
    (out / "review" / "sites.json").write_text(json.dumps([
        {"cls": "sql", "file": "api.py", "line": 4, "code": "cur.execute('select ' + q)", "id": "s1"},
        {"cls": "exec", "file": "jobs.py", "line": 9, "code": "subprocess.run(cmd)", "id": "s2"}, {"bad": 1}]), encoding="utf-8")  # fmt: skip
    report = {"findings": [_review_finding().model_dump(mode="json")], "review": {"status": "done" if review_done else "not_run"}}
    return out, report


SCAN = {"routes": [{"file": "api.py", "method": "GET", "path": "/search", "line": 1}, {"file": "", "path": "/x"}]}


def test_code_writes_entry_points_sinks_and_the_reviews_paths(tmp_path: Path) -> None:
    out, report = _out(tmp_path, review_done=True)
    tm = threat_model.from_code(out, SCAN, report)
    assert [(e.method, e.path) for e in tm.entry_points] == [("GET", "/search")]
    assert [(s.cls, s.file) for s in tm.sinks] == [("sql", "api.py"), ("exec", "jobs.py")] and set(tm.sink_classes) == {"sql", "exec"}
    [flow] = tm.flows
    assert flow.title == "SQL injection in search" and flow.owasp == ["A05"] and [s.line for s in flow.steps] == [2, 4]
    assert tm.review_ran and tm.boundaries == [] and tm.inputs == []


def test_without_a_finished_review_there_are_no_sinks_or_paths(tmp_path: Path) -> None:
    out, report = _out(tmp_path, review_done=False)
    tm = threat_model.from_code(out, SCAN, report)
    assert tm.sinks == [] and tm.flows == [] and not tm.review_ran and len(tm.entry_points) == 1
    assert threat_model.from_code(out, {}, None).entry_points == []


def test_the_agents_boundaries_and_inputs_need_checked_quotes(tmp_path: Path) -> None:
    root = tmp_path / "app"
    root.mkdir()
    (root / "api.py").write_text("q = request.args['q']\nreply = client.chat(q)\n", encoding="utf-8")
    raw = {"boundaries": [
        {"name": "server to model provider", "between": "the API and OpenAI", "quotes": [{"file": "api.py", "quote": "reply = client.chat(q)"}]},
        {"name": "invented", "between": "x", "quotes": [{"file": "api.py", "quote": "not in the file"}]}],
        "inputs": [
        {"name": "search query", "reaches": "the model", "quotes": [{"file": "api.py", "quote": "q = request.args['q']"}]},
        {"name": "no quote", "quotes": []}]}  # fmt: skip
    tm = threat_model.check(raw, threat_model.from_code(tmp_path / "none", {}, None), QuoteRepo(root, [], None))
    assert [b.name for b in tm.boundaries] == ["server to model provider"]
    assert [(i.name, i.reaches) for i in tm.inputs] == [("search query", "the model")]
    assert [d["reason"] for d in tm.dropped] == ["the quote is not in api.py", "it needs a quote of the code"]
    assert threat_model.check(None, tm, QuoteRepo(root, [], None)).boundaries == []  # an invalid answer adds nothing


def test_the_route_classification_marks_entry_points_and_adds_stored_content_as_an_input(tmp_path: Path) -> None:
    from vibesecure.schema.attack import RouteMap

    tm = threat_model.from_code(tmp_path, {"routes": [{"file": "api.ts", "method": "POST", "path": "/api/chat", "line": 1},
                                                      {"file": "notes.ts", "method": "POST", "path": "/api/notes", "line": 1},
                                                      {"file": "h.ts", "method": "GET", "path": "/health", "line": 1}]}, None)  # fmt: skip
    rmap = RouteMap.model_validate({"routes": [
        {"method": "POST", "path": "/api/chat", "file": "api.ts", "kind": "agent", "fields": [{"name": "messages", "quotes": []}]},
        {"method": "POST", "path": "/api/notes", "file": "notes.ts", "kind": "ingestion", "quotes": [{"file": "notes.ts", "quote": "insert(note)"}],
         "fields": [{"name": "text", "quotes": [{"file": "notes.ts", "quote": "const note = body.text"}]}]}]})  # fmt: skip
    out = threat_model.with_routes(tm, rmap)
    kinds = {e.path: (e.kind, e.fields) for e in out.entry_points}
    assert kinds == {"/api/chat": ("agent", ["messages"]), "/api/notes": ("ingestion", ["text"]), "/health": (None, [])}
    [stored] = out.inputs
    assert stored.by == "code" and stored.name == "content stored by POST /api/notes (text)" and "later" in stored.reaches
    assert [q.quote for q in stored.quotes] == ["insert(note)", "const note = body.text"]
    assert threat_model.with_routes(tm, None) == tm
    # the agent's inputs come after code's, never instead of them
    root = tmp_path / "app"
    root.mkdir()
    (root / "api.ts").write_text("const q = body.q\n", encoding="utf-8")
    raw = {"inputs": [{"name": "query", "quotes": [{"file": "api.ts", "quote": "const q = body.q"}]}]}
    assert [i.name for i in threat_model.check(raw, out, QuoteRepo(root, [], None)).inputs] == [stored.name, "query"]
