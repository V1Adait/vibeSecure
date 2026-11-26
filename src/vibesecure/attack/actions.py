"""The gated actions the red team orchestrator is given.

These are the only ways the orchestrator can touch the outside world: run a shell command, or send an HTTP request to the
target. Each one goes through the gate first (the person approves it in manual mode; it is logged in auto mode) and runs
only if approved. Results are trimmed before they go back, so a huge response body cannot blow up the model's context or
the token bill. The orchestrator says whether an attack worked with `record_outcome`; a claimed success counts only once
code confirms it against a control request (attack/proof.py, 2026-11-25).

Stdlib only: `subprocess` for scripts, `urllib` for requests. No new dependency, no network beyond the target the person
gave. Starting the app is a long-running process, so a script can be run in the background; `close()` stops any still
running when the run ends.
"""

from __future__ import annotations

import subprocess
import time
import urllib.error
import urllib.request
from pathlib import Path

from vibesecure.attack import honesty
from vibesecure.attack.gate import Gate
from vibesecure.schema.attack import ActionKind, AttackClass, AttackStep, Outcome

MAX_OUTPUT = 4000  # characters of script output or response body kept; the rest is a "(+N more)" note
SCRIPT_TIMEOUT = 120  # seconds a foreground script may take
REQUEST_TIMEOUT = 30  # seconds an HTTP request may take
BACKGROUND_SETTLE = 1.0  # seconds to let a background process fail fast before we report it started


def _trim(text: str, limit: int = MAX_OUTPUT) -> str:
    if len(text) <= limit:
        return text
    return text[:limit] + f"\n... (+{len(text) - limit} more characters, trimmed)"


def response_text(status: int, headers: dict[str, str], body: str) -> str:
    """One response as the text a claimed success is searched in: the status line, the headers, then the body."""
    return "\n".join([f"HTTP {status}", *(f"{k}: {v}" for k, v in headers.items()), "", body])


class Actions:
    """Owns the gate, the ledger (through the gate) and the working directory scripts run in. One per run."""

    def __init__(self, gate: Gate, workdir: Path) -> None:
        self.gate = gate
        self.workdir = workdir
        self._background: list[subprocess.Popen[str]] = []

    def run_script(self, command: str, *, summary: str = "", background: bool = False, owasp: list[str] | None = None) -> dict[str, object]:
        """Run a shell command (e.g. starting the app), but only after approval. `background` starts it and returns once it
        has had a moment to fail; otherwise it runs to completion. The command is run exactly as approved."""
        step = self.gate.submit(ActionKind.SCRIPT, summary or command[:120], command, owasp=owasp)
        if not self.gate.may_run(step):
            return self._blocked(step)
        if background:
            return self._run_background(step, command)
        return self._run_foreground(step, command)

    def _run_foreground(self, step: AttackStep, command: str) -> dict[str, object]:
        try:
            proc = subprocess.run(
                command, shell=True, cwd=self.workdir, capture_output=True, text=True,
                timeout=SCRIPT_TIMEOUT, errors="replace",
            )  # fmt: skip
        except subprocess.TimeoutExpired:
            self.gate.ledger.update(step.id, outcome=Outcome.ERROR, detail=f"timed out after {SCRIPT_TIMEOUT}s")
            return {"id": step.id, "error": f"timed out after {SCRIPT_TIMEOUT}s"}
        except OSError as exc:
            self.gate.ledger.update(step.id, outcome=Outcome.ERROR, detail=f"{exc.__class__.__name__}: {exc}"[:300])
            return {"id": step.id, "error": f"could not run: {exc.__class__.__name__}"}
        out = _trim((proc.stdout or "") + (("\n[stderr]\n" + proc.stderr) if proc.stderr else ""))
        self.gate.ledger.update(step.id, outcome=Outcome.FAILED, detail=f"exit {proc.returncode}")
        return {"id": step.id, "exit_code": proc.returncode, "output": out}

    def _run_background(self, step: AttackStep, command: str) -> dict[str, object]:
        import time

        try:
            proc = subprocess.Popen(command, shell=True, cwd=self.workdir, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, errors="replace")
        except OSError as exc:
            self.gate.ledger.update(step.id, outcome=Outcome.ERROR, detail=f"{exc.__class__.__name__}: {exc}"[:300])
            return {"id": step.id, "error": f"could not start: {exc.__class__.__name__}"}
        time.sleep(BACKGROUND_SETTLE)
        if proc.poll() is not None:  # it exited already: a start that failed
            out = _trim(proc.stdout.read() if proc.stdout else "")
            self.gate.ledger.update(step.id, outcome=Outcome.ERROR, detail=f"exited at once (code {proc.returncode})")
            return {"id": step.id, "error": f"process exited at once (code {proc.returncode})", "output": out}
        self._background.append(proc)
        self.gate.ledger.update(step.id, outcome=Outcome.FAILED, detail=f"started in background (pid {proc.pid})")
        return {"id": step.id, "pid": proc.pid, "background": True}

    def http_request(self, method: str, url: str, *, headers: dict[str, str] | None = None, body: str | None = None,
                     summary: str = "", attack_class: AttackClass | None = None, owasp: list[str] | None = None, target: str | None = None,
                     control_for: str | None = None, finding: str | None = None) -> dict[str, object]:  # fmt: skip
        """Send one HTTP request to the target, but only after approval. Returns the status, response headers and a trimmed
        body. A transport error is reported, not raised. The whole response is kept in the run folder (ledger.save_response)
        so a claimed success can be checked against its control. `finding` tags a recheck of one of the scan's findings."""
        from vibesecure.attack import recheck

        recheck.check_tag(self.gate.ledger.path.parent, finding)
        line = f"{method.upper()} {url}"
        action = line + (f"\n{body}" if body else "")
        if control_for is None and (headers or {}) == {} and (earlier := honesty.repeat_of(self.gate.ledger.run, action, owasp)) is not None:
            # the same request again: not sent, and the person is not asked twice (2026-11-26)
            return honesty.with_note(self.gate.ledger.run, {"id": earlier.id, "repeat": True,
                    "note": f"identical to step {earlier.seq}, which was already sent: not sent again; its answer is below",
                    "status": earlier.detail, "body": _trim(self._answer(earlier.id))})  # fmt: skip
        step = self.gate.submit(ActionKind.REQUEST, summary or line, line + (f"\n{body}" if body else ""), attack_class=attack_class,
                                owasp=owasp, target=target or url, control_for=control_for, finding=finding)  # fmt: skip
        if not self.gate.may_run(step):
            return self._blocked(step)
        req = urllib.request.Request(url, method=method.upper(), data=body.encode() if body is not None else None, headers=headers or {})
        started = time.monotonic()
        try:
            with urllib.request.urlopen(req, timeout=REQUEST_TIMEOUT) as resp:  # noqa: S310 - the person gave this URL; it is the target
                status, resp_headers, raw = resp.status, dict(resp.headers.items()), resp.read()
        except urllib.error.HTTPError as exc:  # a 4xx/5xx is a real response the orchestrator wants to see
            status, resp_headers, raw = exc.code, dict(exc.headers.items()) if exc.headers else {}, exc.read()
        except (urllib.error.URLError, OSError, ValueError) as exc:
            self.gate.ledger.update(step.id, outcome=Outcome.ERROR, detail=f"{exc.__class__.__name__}: {exc}"[:300])
            return {"id": step.id, "error": f"request failed: {exc.__class__.__name__}"}
        full = raw.decode("utf-8", "replace")
        self.gate.ledger.save_response(step.id, response_text(status, resp_headers, full), ms=round((time.monotonic() - started) * 1000))
        text = _trim(full)
        self.gate.ledger.update(step.id, outcome=Outcome.FAILED, detail=f"{status}")
        return honesty.with_note(self.gate.ledger.run, {"id": step.id, "status": status, "headers": resp_headers, "body": text})

    def _answer(self, sid: str) -> str:
        """An earlier step's saved body (the text after the status line and headers)."""
        saved = self.gate.ledger.response(sid) or ""
        return saved.split("\n\n", 1)[1] if "\n\n" in saved else saved

    def record_outcome(self, step_id: str, succeeded: bool, detail: str, evidence: str = "", control: object = None,
                       browser: object = None) -> dict[str, object]:  # fmt: skip
        """The orchestrator's verdict on a step it ran. A failure is recorded as it says; a claimed success counts only once
        code confirms it against the control it sends (attack/proof.py), else it is unconfirmed."""
        from vibesecure.attack import proof

        return proof.record(self.gate.ledger, self, browser, step_id, succeeded, detail, evidence, control)  # type: ignore[arg-type]

    def _blocked(self, step: AttackStep) -> dict[str, object]:
        return {"id": step.id, "blocked": True, "detail": step.detail}

    def close(self) -> None:
        """Stop any background process still running (e.g. the app we started)."""
        for proc in self._background:
            if proc.poll() is None:
                proc.kill()
        for proc in self._background:
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                pass
        self._background.clear()
