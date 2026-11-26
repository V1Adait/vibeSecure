"""Drive a real browser against the target, for the things a plain HTTP request cannot reach: DOM-based XSS (a payload
that only runs once the page's own JavaScript executes) and login flows (fill a form, submit, keep the session).

Like every other action, a browser step goes through the gate first (approved in manual mode, logged in auto mode). The
browser only ever points at the target the operator gave. Playwright's sync API must be used from one thread, so the
whole browser lives on a single-worker executor and every call is marshalled onto it; the gate's approval runs on the
caller's thread first, so waiting for the operator never ties up the browser.

A classic XSS proof is a dialog (alert/confirm/prompt) firing, so we capture any dialog the page opens and report it; the
orchestrator decides from that (and the page state) whether an injection actually executed.
"""

from __future__ import annotations

import time
from concurrent.futures import ThreadPoolExecutor
from typing import TYPE_CHECKING, Any

from vibesecure.attack.actions import _trim
from vibesecure.attack.gate import Gate
from vibesecure.schema.attack import ActionKind, AttackStep, Outcome

if TYPE_CHECKING:
    from playwright.sync_api import Page

NAV_TIMEOUT = 20000  # ms for a navigation or a selector to settle


def page_text(snap: dict[str, Any]) -> str:
    """One browser step's result as the text a claimed success is searched in: the page, then every dialog that fired."""
    return "\n".join([f"URL {snap.get('url')}", f"TITLE {snap.get('title') or ''}", str(snap.get("text") or ""),
                      *(f"DIALOG {d}" for d in snap.get("dialogs") or [])])  # fmt: skip


class BrowserDriver:
    """One browser for one run. Started lazily on the first action. Shares the run's gate (and so its ledger)."""

    def __init__(self, gate: Gate, headless: bool = True) -> None:
        self.gate = gate
        self.headless = headless
        self._ex = ThreadPoolExecutor(max_workers=1)  # Playwright sync objects are bound to this one thread
        self._started = False
        self._pw: Any = None
        self._browser: Any = None
        self._page: Page | None = None
        self._dialogs: list[str] = []

    # --- lifecycle (all on the worker thread) ---------------------------------
    def _start(self) -> None:
        from playwright.sync_api import sync_playwright

        self._pw = sync_playwright().start()
        self._browser = self._pw.chromium.launch(headless=self.headless)
        self._page = self._browser.new_page()

        def on_dialog(d: Any) -> None:  # a dialog firing (alert/confirm/prompt) is classic evidence an injected script ran
            self._dialogs.append(f"{d.type}: {d.message}")
            d.dismiss()

        self._page.on("dialog", on_dialog)

    def _ensure(self) -> None:
        if not self._started:
            self._ex.submit(self._start).result()
            self._started = True

    def close(self) -> None:
        def shut() -> None:
            if self._browser is not None:
                self._browser.close()
            if self._pw is not None:
                self._pw.stop()

        if self._started:
            try:
                self._ex.submit(shut).result(timeout=15)
            except Exception:  # noqa: BLE001 - best-effort teardown
                pass
        self._ex.shutdown(wait=False)

    # --- gated actions --------------------------------------------------------
    def goto(self, url: str, *, summary: str = "", owasp: list[str] | None = None, control_for: str | None = None,
             finding: str | None = None) -> dict[str, Any]:  # fmt: skip
        self._tag(finding)
        step = self.gate.submit(ActionKind.BROWSER, summary or f"open {url}", f"GOTO {url}", owasp=owasp, target=url, control_for=control_for,
                                finding=finding)  # fmt: skip
        if not self.gate.may_run(step):
            return {"id": step.id, "blocked": True, "detail": step.detail}

        def nav() -> dict[str, Any]:
            self._dialogs.clear()
            assert self._page is not None
            resp = self._page.goto(url, wait_until="domcontentloaded", timeout=NAV_TIMEOUT)
            return self._snapshot(status=resp.status if resp else None)

        return self._do(step, nav)

    def click(self, selector: str, *, summary: str = "", owasp: list[str] | None = None, control_for: str | None = None,
              finding: str | None = None) -> dict[str, Any]:  # fmt: skip
        self._tag(finding)
        step = self.gate.submit(ActionKind.BROWSER, summary or f"click {selector}", f"CLICK {selector}", owasp=owasp, control_for=control_for,
                                finding=finding)  # fmt: skip
        if not self.gate.may_run(step):
            return {"id": step.id, "blocked": True, "detail": step.detail}

        def act() -> dict[str, Any]:
            assert self._page is not None
            self._page.click(selector, timeout=NAV_TIMEOUT)
            return self._snapshot()

        return self._do(step, act)

    def fill(self, selector: str, value: str, *, summary: str = "", owasp: list[str] | None = None,
             control_for: str | None = None, finding: str | None = None) -> dict[str, Any]:  # fmt: skip
        self._tag(finding)
        step = self.gate.submit(ActionKind.BROWSER, summary or f"fill {selector}", f"FILL {selector} = {value}", owasp=owasp, control_for=control_for,
                                finding=finding)  # fmt: skip
        if not self.gate.may_run(step):
            return {"id": step.id, "blocked": True, "detail": step.detail}

        def act() -> dict[str, Any]:
            assert self._page is not None
            self._page.fill(selector, value, timeout=NAV_TIMEOUT)
            return self._snapshot()

        return self._do(step, act)

    def snapshot(self) -> dict[str, Any]:
        """Read-only: the current page, with no gate. Null-safe before the first navigation."""
        if not self._started or self._page is None:
            return {"url": None, "title": None, "text": "", "dialogs": []}
        return self._ex.submit(self._snapshot).result()

    def _tag(self, finding: str | None) -> None:
        from vibesecure.attack import recheck

        recheck.check_tag(self.gate.ledger.path.parent, finding)

    # --- helpers (worker thread) ----------------------------------------------
    def _do(self, step: AttackStep, fn: Any) -> dict[str, Any]:
        self._ensure()
        started = time.monotonic()
        try:
            result = self._ex.submit(fn).result()
        except Exception as exc:  # noqa: BLE001 - a Playwright error is a result to report, not a crash
            self.gate.ledger.update(step.id, outcome=Outcome.ERROR, detail=f"{exc.__class__.__name__}: {exc}"[:300])
            return {"id": step.id, "error": f"browser action failed: {exc.__class__.__name__}"}
        self.gate.ledger.save_response(step.id, page_text(result), ms=round((time.monotonic() - started) * 1000))
        self.gate.ledger.update(step.id, outcome=Outcome.FAILED, detail=("dialog: " + "; ".join(result["dialogs"]))[:300] if result.get("dialogs") else "ok")
        from vibesecure.attack import honesty

        return honesty.with_note(self.gate.ledger.run, {"id": step.id, **result})

    def _snapshot(self, status: int | None = None) -> dict[str, Any]:
        assert self._page is not None
        return {
            "url": self._page.url,
            "title": _trim(self._page.title(), 300),
            "status": status,
            "text": _trim(self._page.inner_text("body") if self._page.query_selector("body") else ""),
            "dialogs": list(self._dialogs),  # dialogs that fired (alert/confirm/prompt) — an XSS payload running shows here
        }
