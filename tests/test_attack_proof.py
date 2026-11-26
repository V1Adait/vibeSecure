"""A claimed red-team success counts only once code confirms it against a control it sends (docs/decisions.md,
2026-11-25): the evidence text must be in the claimed response and not in the control's; otherwise it is unconfirmed."""

from __future__ import annotations

import threading
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any

import pytest

from vibesecure.attack.actions import Actions
from vibesecure.attack.coverage import coverage_table
from vibesecure.attack.gate import Gate
from vibesecure.attack.graph import attack_graph_data
from vibesecure.attack.ledger import Ledger
from vibesecure.schema.attack import ActionKind, AttackMode, AttackScope, AttackStep, Coverage, Outcome

VICTIM = "alice@example.com"


class _Notes(BaseHTTPRequestHandler):
    same_for_all = False  # an app that answers every id with the same page

    def do_GET(self) -> None:  # noqa: N802
        if self.same_for_all or self.path == "/notes/42":
            self.send_response(200)
            self.end_headers()
            self.wfile.write(f'{{"owner": "{VICTIM}", "text": "a note"}}'.encode())
        else:
            self.send_response(404)
            self.end_headers()
            self.wfile.write(b'{"error": "not found"}')

    def log_message(self, *a: object) -> None:
        pass


@pytest.fixture
def app() -> Iterator[str]:
    _Notes.same_for_all = False
    httpd = HTTPServer(("127.0.0.1", 0), _Notes)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    try:
        yield f"http://127.0.0.1:{httpd.server_address[1]}"
    finally:
        httpd.shutdown()
        httpd.server_close()


def _actions(tmp_path: Path, mode: AttackMode = AttackMode.AUTO, approver: Any = None) -> Actions:
    led = Ledger.create(tmp_path, target_url="http://127.0.0.1", scope=AttackScope.REPO, mode=mode)
    return Actions(Gate(led, mode, approver=approver), tmp_path)


def _claim(act: Actions, app: str) -> str:
    return str(act.http_request("GET", f"{app}/notes/42", summary="read note 42 as another user", owasp=["A01"])["id"])


def _step(act: Actions, sid: str) -> AttackStep:
    return act.gate.ledger.step(sid)


def test_a_claim_confirmed_against_its_control_is_a_proof(tmp_path: Path, app: str) -> None:
    act = _actions(tmp_path)
    sid = _claim(act, app)
    res = act.record_outcome(sid, True, "note 42 belongs to alice", VICTIM, {"method": "GET", "url": f"{app}/notes/99999"})
    step = _step(act, sid)
    assert res["outcome"] == "succeeded" and step.outcome is Outcome.SUCCEEDED
    assert step.proof is not None and step.proof.confirmed and step.proof.evidence == VICTIM
    [control] = [s for s in act.gate.ledger.run.steps if s.control_for == sid]
    assert step.proof.control_steps == [control.id] and control.kind is ActionKind.REQUEST
    assert "404" in (act.gate.ledger.response(control.id) or "")
    assert coverage_table(act.gate.ledger.run)["A01"] is Coverage.PROVEN


def test_an_app_that_answers_every_id_the_same_is_not_a_proof(tmp_path: Path, app: str) -> None:
    _Notes.same_for_all = True
    act = _actions(tmp_path)
    sid = _claim(act, app)
    res = act.record_outcome(sid, True, "idor", VICTIM, {"method": "GET", "url": f"{app}/notes/99999"})
    assert res["outcome"] == "unconfirmed" and "also in the control's response" in str(res["reason"])
    assert coverage_table(act.gate.ledger.run)["A01"] is Coverage.ATTEMPTED  # an attempt, never a proof


@pytest.mark.parametrize(("evidence", "control", "reason"), [
    ("bob@example.com", {"method": "GET", "url": "/x"}, "not in the claimed step's response"),
    ("alice", {"method": "GET", "url": "/x"}, "at least 8 characters"),
    (VICTIM, None, "a request control is"),
    (VICTIM, {"method": "POST", "url": "{app}/notes/99999"}, "another method"),
    (VICTIM, {"method": "GET", "url": "http://elsewhere.example/notes/1"}, "another origin"),
    (VICTIM, {"method": "GET", "url": "{app}/missing"}, "another endpoint"),
])  # fmt: skip
def test_a_claim_code_cannot_check_is_unconfirmed(tmp_path: Path, app: str, evidence: str, control: Any, reason: str) -> None:
    act = _actions(tmp_path)
    sid = _claim(act, app)
    if isinstance(control, dict):
        control = {k: v.replace("{app}", app) for k, v in control.items()}
    res = act.record_outcome(sid, True, "claimed", evidence, control)
    assert res["outcome"] == "unconfirmed" and reason in str(res["reason"])
    assert _step(act, sid).proof is not None and not _step(act, sid).proof.confirmed  # type: ignore[union-attr]


def test_a_script_step_or_a_control_step_is_never_a_proof(tmp_path: Path, app: str) -> None:
    act = _actions(tmp_path)
    script = str(act.run_script("echo alice@example.com")["id"])
    assert "script step is not a proof" in str(act.record_outcome(script, True, "x", VICTIM, {})["reason"])
    sid = _claim(act, app)
    act.record_outcome(sid, True, "x", VICTIM, {"method": "GET", "url": f"{app}/notes/99999"})
    control = next(s.id for s in act.gate.ledger.run.steps if s.control_for == sid)
    assert "control step is not a proof" in str(act.record_outcome(control, True, "x", VICTIM, {})["reason"])


def test_in_manual_mode_the_person_approves_the_control_and_a_rejection_leaves_it_unconfirmed(tmp_path: Path, app: str) -> None:
    answers = iter([True, False])  # approve the claimed request, reject its control
    act = _actions(tmp_path, AttackMode.MANUAL, approver=lambda step: next(answers))
    sid = _claim(act, app)
    res = act.record_outcome(sid, True, "x", VICTIM, {"method": "GET", "url": f"{app}/notes/99999"})
    assert res["outcome"] == "unconfirmed" and "rejected" in str(res["reason"])
    [control] = [s for s in act.gate.ledger.run.steps if s.control_for == sid]
    assert control.outcome is Outcome.BLOCKED and control.summary == f"control for step {_step(act, sid).seq}"


def test_a_failure_is_recorded_as_the_orchestrator_says(tmp_path: Path, app: str) -> None:
    act = _actions(tmp_path)
    sid = _claim(act, app)
    assert act.record_outcome(sid, False, "the app held")["outcome"] == "failed"
    assert _step(act, sid).proof is None and len(act.gate.ledger.run.steps) == 1  # no control sent


class _FakeBrowser:
    """Stands in for the Playwright driver: each action is a gated browser step whose page text is saved."""

    def __init__(self, act: Actions, pages: dict[str, str]) -> None:
        self.gate, self.pages, self.at = act.gate, pages, ""

    def _do(self, action: str, summary: str, owasp: list[str] | None, control_for: str | None, target: str | None = None) -> dict[str, Any]:
        step = self.gate.submit(ActionKind.BROWSER, summary, action, owasp=owasp, target=target, control_for=control_for)
        self.gate.ledger.save_response(step.id, self.pages.get(self.at, ""))
        self.gate.ledger.update(step.id, outcome=Outcome.FAILED, detail="ok")
        return {"id": step.id}

    def goto(self, url: str, *, summary: str = "", owasp: list[str] | None = None, control_for: str | None = None) -> dict[str, Any]:
        self.at = url
        return self._do(f"GOTO {url}", summary, owasp, control_for, target=url)

    def fill(self, selector: str, value: str, *, summary: str = "", owasp: list[str] | None = None, control_for: str | None = None) -> dict[str, Any]:
        self.at = f"{self.at}+{value}"
        return self._do(f"FILL {selector} = {value}", summary, owasp, control_for)

    def click(self, selector: str, *, summary: str = "", owasp: list[str] | None = None, control_for: str | None = None) -> dict[str, Any]:
        return self._do(f"CLICK {selector}", summary, owasp, control_for)


def test_a_browser_claim_is_checked_against_the_same_actions_without_the_payload(tmp_path: Path) -> None:
    act = _actions(tmp_path)
    site = "http://app.test/search"
    pages = {f"{site}+<img src=x onerror=alert(1337)>": "results\nDIALOG alert: 1337 xss ran", f"{site}+hello": "results for hello"}
    br = _FakeBrowser(act, pages)
    br.goto(site, owasp=["A05"])
    claimed = str(br.fill("#q", "<img src=x onerror=alert(1337)>", owasp=["A05"])["id"])
    res = act.record_outcome(claimed, True, "dom xss", "alert: 1337 xss ran", [{"goto": site}, {"fill": ["#q", "hello"]}], browser=br)
    assert res["outcome"] == "succeeded" and len(res["control_steps"]) == 2  # type: ignore[arg-type]
    bad = act.record_outcome(claimed, True, "dom xss", "alert: 1337 xss ran", [{"click": "#go"}], browser=br)
    assert bad["outcome"] == "unconfirmed" and "starts by opening a page" in str(bad["reason"])
    other = act.record_outcome(claimed, True, "dom xss", "alert: 1337 xss ran", [{"goto": "http://evil.test/"}], browser=br)
    assert "another origin" in str(other["reason"])


def test_results_list_unconfirmed_claims_with_both_responses(tmp_path: Path, app: str) -> None:
    _Notes.same_for_all = True
    act = _actions(tmp_path)
    sid = _claim(act, app)
    act.record_outcome(sid, True, "idor", VICTIM, {"method": "GET", "url": f"{app}/notes/99999"})
    data = attack_graph_data(act.gate.ledger.run, tmp_path)
    [u] = data["unconfirmed"]
    assert u["evidence"] == VICTIM and "also in the control" in u["reason"]
    assert VICTIM in u["claimed"] and VICTIM in u["control"]
    assert data["verdict"]["proven"] == 0
    assert attack_graph_data(act.gate.ledger.run)["unconfirmed"][0]["claimed"] == ""  # no folder: no responses read
