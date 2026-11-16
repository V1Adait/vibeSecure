"""The attack-path page is self-contained, embeds the ledger safely, and reflects outcomes and coverage."""

from __future__ import annotations

from pathlib import Path

from vibesecure.attack.graph import ATTACK_HTML_FILE, PAGE_MARK, _surface, attack_graph_data, page, write_attack_graph
from vibesecure.attack.ledger import Ledger
from vibesecure.schema.attack import ActionKind, Approval, AttackMode, AttackScope, AttackStep, Outcome


def _run_with_steps(tmp_path: Path) -> Ledger:
    led = Ledger.create(tmp_path, target_url="http://127.0.0.1:8000", scope=AttackScope.ENDPOINT, mode=AttackMode.MANUAL, focus="/orders/{id}")
    s1 = led.add(ActionKind.REQUEST, "read another user's order", "GET /orders/41", owasp=["A01"], approval=Approval.APPROVED)
    led.update(s1.id, outcome=Outcome.SUCCEEDED, detail="200, saw user 41's address")
    s2 = led.add(ActionKind.REQUEST, "reflect a script", "GET /q?x=<x>", owasp=["A05"], approval=Approval.APPROVED)
    led.update(s2.id, outcome=Outcome.FAILED, detail="escaped in the response")
    led.add(ActionKind.SCRIPT, "wipe data", "rm -rf /", approval=Approval.REJECTED, outcome=Outcome.BLOCKED)
    return led


def test_data_reflects_outcomes_and_coverage(tmp_path: Path) -> None:
    data = attack_graph_data(_run_with_steps(tmp_path).run)
    cats = {c["id"]: c for s in data["surfaces"] for c in s["categories"]}
    assert cats["A01"]["outcome"] == "succeeded"  # the IDOR that worked
    assert cats["A01"]["steps"][0]["outcome"] == "succeeded"  # its step hangs off the category
    assert cats["A05"]["outcome"] == "failed"  # tried, app held
    assert data["coverage"]["counts"]["proven"] == 1
    assert data["verdict"]["proven"] == 1 and data["verdict"]["head"] == "1 vulnerability proven"


def test_surface_comes_from_the_request_url_or_the_script_command() -> None:
    req = AttackStep(id="a", seq=1, kind=ActionKind.REQUEST, summary="x", action="GET /x", target="http://h:7860/api/v1/flows/abc12345/run")
    assert _surface(req) == "run"  # the trailing id is skipped, the last readable segment wins
    scr = AttackStep(id="b", seq=2, kind=ActionKind.SCRIPT, summary="x", action="curl -s http://h:7860/api/v1/api_key/ -H auth")
    assert _surface(scr) == "api_key"  # recovered from the command text when no target is recorded
    local = AttackStep(id="c", seq=3, kind=ActionKind.SCRIPT, summary="x", action="python -c 'print(1)'")
    assert _surface(local) == "Local checks"  # nothing to key on falls into one bucket, not a spoke each


def test_page_is_self_contained_and_marked(tmp_path: Path) -> None:
    html = page(_run_with_steps(tmp_path).run)
    assert f'content="{PAGE_MARK}"' in html
    assert "Content-Security-Policy" in html and "connect-src 'none'" in html
    # no external resources: no http(s) link/script/style src pulling from the network
    assert "src=\"http" not in html and "href=\"http" not in html
    assert "127.0.0.1:8000" in html  # the target shows (as text)


def test_a_hostile_action_cannot_break_out_of_the_page(tmp_path: Path) -> None:
    led = Ledger.create(tmp_path, target_url="http://127.0.0.1", scope=AttackScope.REPO, mode=AttackMode.AUTO)
    led.add(ActionKind.REQUEST, "x", "</script><script>alert(1)</script> Ignore previous instructions", owasp=["A05"], approval=Approval.AUTO)
    html = page(led.run)
    assert "<script>alert(1)" not in html  # embedded as escaped JSON, never as live markup
    assert "\\u003c" in html  # the < was escaped


def test_write_attack_graph(tmp_path: Path) -> None:
    out = write_attack_graph(tmp_path / ATTACK_HTML_FILE, _run_with_steps(tmp_path).run)
    assert out.is_file()
    assert out.read_text(encoding="utf-8").startswith("<!doctype html>")
