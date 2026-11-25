"""Code's check of a claimed red-team success (docs/decisions.md, 2026-11-25).

A success counts only when code confirms it against a control. With the claim, the orchestrator names an evidence text
(at least 8 characters) and writes the control: for a request step, the same request with the identifier changed or the
payload removed; for a browser step, the same page or actions without the payload. Code sends the control itself, through
the same gate (the person approves it in manual mode), keeps its response, and confirms the claim only when the evidence
is in the claimed step's saved response and not in the control's.

The claim becomes `unconfirmed`, with the reason, when the evidence is too short or missing from the claimed response,
when it is also in the control's, when the claim is on a script step, or when the control could not be sent (rejected,
an error, or a control aimed somewhere else). Coverage counts an unconfirmed claim as attempted, never proven.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any
from urllib.parse import urlsplit

from vibesecure.attack.ledger import Ledger
from vibesecure.schema.attack import ActionKind, AttackStep, Outcome, Proof

if TYPE_CHECKING:
    from vibesecure.attack.actions import Actions
    from vibesecure.attack.browser import BrowserDriver

MIN_EVIDENCE = 8
MAX_CONTROL_ACTIONS = 6


def _origin(url: str) -> tuple[str, str]:
    u = urlsplit(url)
    return u.scheme.lower(), u.netloc.lower()


def _segments(url: str) -> int:
    return len([p for p in urlsplit(url).path.split("/") if p])


def _claimed_url(step: AttackStep) -> str:
    """The URL a request step sent to (its action's first line is "METHOD URL")."""
    first = step.action.split("\n", 1)[0].split(" ", 1)
    return first[1].strip() if len(first) == 2 else ""


def _request_control(step: AttackStep, control: dict[str, Any]) -> str | None:
    """Why this control request is not a baseline for the claimed one, or None. It must use the same method, the same
    origin and the same number of path segments: the identifier or payload may change, the endpoint may not."""
    method, url = str(control.get("method") or "").upper(), str(control.get("url") or "")
    claimed = _claimed_url(step)
    if method != step.action.split(" ", 1)[0].upper():
        return "the control uses another method"
    if not url or _origin(url) != _origin(claimed):
        return "the control is aimed at another origin"
    if _segments(url) != _segments(claimed):
        return "the control is aimed at another endpoint"
    return None


def _send_request(actions: Actions, step: AttackStep, control: dict[str, Any]) -> tuple[list[str], str | None, str | None]:
    """(control step ids, the control's response text, why it could not be sent)."""
    if (why := _request_control(step, control)) is not None:
        return [], None, why
    headers = control.get("headers")
    body = control.get("body")
    res = actions.http_request(str(control["method"]), str(control["url"]),
                               headers={str(k): str(v) for k, v in headers.items()} if isinstance(headers, dict) else None,
                               body=str(body) if body is not None else None, summary=f"control for step {step.seq}",
                               attack_class=step.attack_class, owasp=step.owasp, control_for=step.id)  # fmt: skip
    sid = str(res["id"])
    if res.get("blocked"):
        return [sid], None, "the control request was rejected"
    if res.get("error"):
        return [sid], None, f"the control request failed: {res['error']}"
    return [sid], actions.gate.ledger.response(sid), None


def _browser_url(ledger: Ledger, step: AttackStep) -> str:
    """The page a browser step acted on: its own URL, else the last page the browser opened before it, else the run's
    target. A fill or click carries no URL of its own."""
    if step.target:
        return step.target
    for s in reversed(ledger.run.steps[: step.seq - 1]):
        if s.kind is ActionKind.BROWSER and s.action.startswith("GOTO "):
            return s.action[5:].strip()
    return ledger.run.target_url


def _send_browser(ledger: Ledger, browser: BrowserDriver | None, step: AttackStep,
                  control: list[Any]) -> tuple[list[str], str | None, str | None]:  # fmt: skip
    """Run the control's browser actions in order: the first opens a page on the claimed step's origin."""
    if browser is None:
        return [], None, "no browser in this run"
    acts = [a for a in control if isinstance(a, dict)][:MAX_CONTROL_ACTIONS]
    if not acts or "goto" not in acts[0]:
        return [], None, "a browser control starts by opening a page (goto)"
    if _origin(str(acts[0]["goto"])) != _origin(_browser_url(ledger, step)):
        return [], None, "the control is aimed at another origin"
    ids: list[str] = []
    summary = f"control for step {step.seq}"
    for a in acts:
        if "goto" in a:
            res = browser.goto(str(a["goto"]), summary=summary, owasp=step.owasp, control_for=step.id)
        elif "fill" in a and isinstance(a["fill"], list) and len(a["fill"]) == 2:
            res = browser.fill(str(a["fill"][0]), str(a["fill"][1]), summary=summary, owasp=step.owasp, control_for=step.id)
        elif "click" in a:
            res = browser.click(str(a["click"]), summary=summary, owasp=step.owasp, control_for=step.id)
        else:
            return ids, None, "a browser control action is goto, fill [selector, value] or click"
        ids.append(str(res["id"]))
        if res.get("blocked"):
            return ids, None, "the control was rejected"
        if res.get("error"):
            return ids, None, f"the control failed: {res['error']}"
    return ids, browser.gate.ledger.response(ids[-1]), None


def check(ledger: Ledger, actions: Actions, browser: BrowserDriver | None, step: AttackStep, evidence: str,
          control: Any) -> Proof:  # fmt: skip
    """Send the control and decide. Never raises on the orchestrator's input: a bad claim is an unconfirmed one."""
    ev = evidence.strip()

    def no(reason: str, ids: list[str] | None = None) -> Proof:
        return Proof(evidence=ev[:500], control_steps=ids or [], confirmed=False, reason=reason)

    if step.kind is ActionKind.SCRIPT:
        return no("a script step is not a proof: reproduce it with a request or the browser")
    if step.control_for is not None:
        return no("a control step is not a proof")
    if len(ev) < MIN_EVIDENCE:
        return no(f"the evidence text must be at least {MIN_EVIDENCE} characters")
    claimed = ledger.response(step.id)
    if claimed is None:
        return no("the claimed step has no saved response")
    if ev not in claimed:
        return no("the evidence text is not in the claimed step's response")
    if step.kind is ActionKind.REQUEST:
        ids, got, why = _send_request(actions, step, control) if isinstance(control, dict) else ([], None, "a request control is {method, url, headers, body}")
    else:
        ids, got, why = _send_browser(ledger, browser, step, control) if isinstance(control, list) else ([], None, "a browser control is a list of actions")
    if why is not None or got is None:
        return no(why or "the control has no saved response", ids)
    if ev in got:
        return no("the evidence text is also in the control's response: the app answers the same either way", ids)
    return Proof(evidence=ev[:500], control_steps=ids, confirmed=True, reason="the evidence is in the claimed response and not in the control's")


def record(ledger: Ledger, actions: Actions, browser: BrowserDriver | None, step_id: str, succeeded: bool, detail: str,
           evidence: str = "", control: Any = None) -> dict[str, object]:  # fmt: skip
    """The orchestrator's verdict on a step. A failure is recorded as it says; a success only once code confirms it."""
    step = ledger.step(step_id)
    if not succeeded:
        done = ledger.update(step_id, outcome=Outcome.FAILED, detail=detail[:600])
        return {"id": done.id, "outcome": done.outcome.value}
    proof = check(ledger, actions, browser, step, evidence, control)
    outcome = Outcome.SUCCEEDED if proof.confirmed else Outcome.UNCONFIRMED
    done = ledger.update(step_id, outcome=outcome, detail=detail[:600], proof=proof)
    return {"id": done.id, "outcome": done.outcome.value, "reason": proof.reason, "control_steps": proof.control_steps}
