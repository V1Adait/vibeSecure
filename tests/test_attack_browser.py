"""The browser driver gates its actions like everything else, and (with Chromium installed) really drives a page."""

from __future__ import annotations

import threading
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest

from vibesecure.attack.browser import BrowserDriver
from vibesecure.attack.gate import Gate
from vibesecure.attack.ledger import Ledger
from vibesecure.schema.attack import Approval, AttackMode, AttackScope, Outcome

ALERT_PAGE = b"<!doctype html><title>Login</title><body><h1>hi</h1><script>alert('xss-fired')</script>" \
             b"<form><input id='u' name='u'><button id='go'>go</button></form></body>"


class _Handler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:  # noqa: N802
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.end_headers()
        self.wfile.write(ALERT_PAGE)

    def log_message(self, *a: object) -> None:
        pass


@pytest.fixture
def server() -> Iterator[str]:
    httpd = HTTPServer(("127.0.0.1", 0), _Handler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    try:
        yield f"http://127.0.0.1:{httpd.server_address[1]}/"
    finally:
        httpd.shutdown()


def _driver(tmp_path: Path, mode: AttackMode, approver=None) -> BrowserDriver:  # type: ignore[no-untyped-def]
    led = Ledger.create(tmp_path, target_url="http://127.0.0.1", scope=AttackScope.REPO, mode=mode)
    return BrowserDriver(Gate(led, mode, approver=approver))


def test_a_rejected_browser_step_never_starts_the_browser(tmp_path: Path) -> None:
    drv = _driver(tmp_path, AttackMode.MANUAL, approver=lambda s: False)
    result = drv.goto("http://127.0.0.1:9/")
    assert result["blocked"] is True
    assert drv._started is False  # Chromium was never launched
    assert drv.gate.ledger.run.steps[0].outcome is Outcome.BLOCKED
    drv.close()


def _chromium_ok() -> bool:
    try:
        from playwright.sync_api import sync_playwright
    except Exception:
        return False
    try:
        with sync_playwright() as pw:
            b = pw.chromium.launch(headless=True)
            b.close()
        return True
    except Exception:
        return False


chromium = pytest.mark.skipif(not _chromium_ok(), reason="Chromium not installed for Playwright")


@chromium
def test_goto_captures_an_alert_as_evidence_of_xss(tmp_path: Path, server: str) -> None:
    drv = _driver(tmp_path, AttackMode.AUTO)
    try:
        result = drv.goto(server, owasp=["A05"])
        assert result.get("status") == 200
        assert "Login" in result["title"]
        assert any("xss-fired" in d for d in result["dialogs"])  # the page's alert() ran and we saw it
        assert drv.gate.ledger.run.steps[0].approval is Approval.AUTO
    finally:
        drv.close()


@chromium
def test_fill_and_click_run_on_one_thread_without_error(tmp_path: Path, server: str) -> None:
    drv = _driver(tmp_path, AttackMode.AUTO)
    try:
        drv.goto(server)
        assert "error" not in drv.fill("#u", "admin")  # second action reuses the same browser thread
        assert "error" not in drv.click("#go")
        snap = drv.snapshot()
        assert snap["url"].startswith("http://127.0.0.1")
    finally:
        drv.close()
