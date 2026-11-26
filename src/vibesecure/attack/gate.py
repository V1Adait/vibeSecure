"""The approval gate.

Every action that touches the person's machine or data — running a script, sending a request, driving the browser — goes
through here before it runs. In `manual` mode the person sees the exact action and approves or rejects it; a rejected
action is never run. In `auto` mode the action runs and is logged. Either way the step is on the ledger before it runs, so
nothing happens off the record.

The gate does not run anything itself; it decides whether the caller (the runner) may. It is frontend-agnostic: the
person's yes/no arrives through an injected `approver`, so the terminal and the app window drive the same engine. Failing
closed is the rule: in manual mode with no approver, an action is rejected, never run.
"""

from __future__ import annotations

from collections.abc import Callable

from vibesecure.attack.ledger import Ledger
from vibesecure.schema.attack import ActionKind, Approval, AttackClass, AttackMode, AttackStep, Outcome

# Given the pending step, return True to approve, False to reject. It should show step.summary and step.action, which is
# the exact command/request as data — never run or interpret the action text to decide.
Approver = Callable[[AttackStep], bool]


class Gate:
    def __init__(self, ledger: Ledger, mode: AttackMode, approver: Approver | None = None) -> None:
        self.ledger = ledger
        self.mode = mode
        self.approver = approver

    def submit(self, kind: ActionKind, summary: str, action: str, *, attack_class: AttackClass | None = None,
               owasp: list[str] | None = None, target: str | None = None, control_for: str | None = None,
               finding: str | None = None) -> AttackStep:  # fmt: skip
        """Record the action and decide whether it may run. The caller runs it only when the returned step's approval is
        APPROVED or AUTO, then calls `ledger.update(step.id, outcome=..., detail=...)` with the result."""
        if self.mode is AttackMode.AUTO:
            return self.ledger.add(kind, summary, action, attack_class=attack_class, owasp=owasp, target=target, approval=Approval.AUTO,
                                   control_for=control_for, finding=finding)  # fmt: skip
        step = self.ledger.add(kind, summary, action, attack_class=attack_class, owasp=owasp, target=target, approval=Approval.PENDING,
                               control_for=control_for, finding=finding)  # fmt: skip
        if self.approver is None:
            return self.ledger.update(step.id, approval=Approval.REJECTED, outcome=Outcome.BLOCKED, detail="no approver: rejected")
        try:
            allowed = self.approver(step)
        except Exception:  # an approver that raises is a rejection: never run on an uncertain answer
            return self.ledger.update(step.id, approval=Approval.REJECTED, outcome=Outcome.BLOCKED, detail="approver error: rejected")
        if allowed:
            return self.ledger.update(step.id, approval=Approval.APPROVED)
        return self.ledger.update(step.id, approval=Approval.REJECTED, outcome=Outcome.BLOCKED, detail="rejected by the person")

    def may_run(self, step: AttackStep) -> bool:
        return step.approval in (Approval.APPROVED, Approval.AUTO)
