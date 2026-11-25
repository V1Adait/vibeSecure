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
