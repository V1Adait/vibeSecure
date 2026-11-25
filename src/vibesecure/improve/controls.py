"""Posture's fixed control catalogue: the 40 controls approved on 2026-11-25 (docs/decisions.md), in eight groups, each
with the evidence that decides its state. Written by us; control ids are stable (history compares runs by them), so a
control is never renumbered, only added.

`blocks` puts an unprotected control in the roadmap's first tier. Where a control rests on Ship items it follows them
(blocks when any of its items blocks or blocks under a condition); where it has none, it is set here. `cwe` narrows the
review's findings under a broad OWASP category to this control, and picks the scan's findings that belong to it.
"""

from __future__ import annotations

from vibesecure.improve.checklist import BY_ID
from vibesecure.schema.posture import Control, Group, Links
from vibesecure.schema.ship import Severity


def _c(id: str, group: Group, title: str, blocks: bool, cwe: tuple[int, ...] | list[int] = (), **links: object) -> Control:
    links["cwe"] = [f"CWE-{n}" for n in cwe]
    return Control(id=id, group=group, title=title, blocks=blocks, links=Links.model_validate(links))


G = Group
CONTROLS: tuple[Control, ...] = (
    # Access and identity
    _c("C01", G.ACCESS, "Admin and internal routes need a login", True,
       ship=["W11"], review=["A01", "A07"], red_team=["A01", "A07"], cwe=[862, 306, 285, 287, 288]),
    _c("C02", G.ACCESS, "Users can reach only their own records", True,
       review=["A01"], red_team=["A01"], cwe=[639, 863, 566]),
    _c("C03", G.ACCESS, "Every database table has row-level security", True,
       ship=["W13"], review=["A01"], cwe=[284, 732],
       checks=["vibesecure.sql.disable-rls", "vibesecure.sql.permissive-policy", "vibesecure.sql.grant-to-public"]),
    _c("C04", G.ACCESS, "Login and signup are rate-limited", False, ship=["W12"], review=["A07"], red_team=["A07"], cwe=[307]),
    _c("C05", G.ACCESS, "Session cookies are Secure, HttpOnly and SameSite", True, ship=["W7"], review=["A07"], cwe=[614, 1004, 1275]),
    _c("C06", G.ACCESS, "CORS allows known origins only", True, ship=["W6"], review=["A01", "A02"], cwe=[942, 346]),
    # Secrets
    _c("C07", G.SECRETS, "No secret reaches the browser", True, ship=["W2"], review=["A02", "LLM02"], cwe=[540, 615]),
    _c("C08", G.SECRETS, "Model API keys are used server-side only", True, ship=["A1"], review=["LLM02"], cwe=[522, 312]),
    _c("C09", G.SECRETS, "No secret is in a system prompt", True, ship=["A2"], review=["LLM07"], red_team=["LLM07"]),
    _c("C10", G.SECRETS, "Leaked keys are rotated", True, ship=["I7"], review=["A02", "A07"], cwe=[798, 259]),
    _c("C11", G.SECRETS, "`.env` files stay out of the image and the deploy", False, ship=["W3"]),
    # Transport and production config
    _c("C12", G.TRANSPORT, "HTTPS is enforced", True, ship=["W4"], review=["A04"], cwe=[319, 523]),
    _c("C13", G.TRANSPORT, "Security headers are set", False, ship=["W5", "W14"], review=["A02"], cwe=[693, 1021]),
    _c("C14", G.TRANSPORT, "Debug mode is off and debug paths are closed", True, ship=["W1", "W8"], review=["A02"], cwe=[489, 215]),
    _c("C15", G.TRANSPORT, "No stack traces or source maps are exposed", False,
       ship=["W9", "W10"], review=["A02", "A10"], cwe=[209, 497]),
    # Injection and output
    _c("C16", G.INJECTION, "Queries and commands are parameterised", True,
       review=["A05"], red_team=["A05"], cwe=[89, 78, 77, 94, 943, 917]),
    _c("C17", G.INJECTION, "Untrusted text is escaped before it is rendered", True,
       review=["A05"], red_team=["A05"], cwe=[79, 80]),
    _c("C18", G.INJECTION, "Model output is never rendered as raw HTML or executed", False,
       ship=["A7"], review=["LLM05"], red_team=["LLM05"]),
    _c("C19", G.INJECTION, "Code the model writes never runs outside a sandbox", True, review=["ASI05"], red_team=["ASI05"]),
    # AI inputs and limits
    _c("C20", G.AI, "Untrusted content is kept apart from instructions", True,
       review=["LLM01", "ASI01"], red_team=["LLM01", "ASI01"]),
    _c("C21", G.AI, "Rules stated in the prompts are enforced in code", True, promise=True),
    _c("C22", G.AI, "AI endpoints are rate-limited per user or IP", True,
       ship=["A3"], review=["LLM10"], red_team=["LLM10"], cwe=[770, 799]),
    _c("C23", G.AI, "Model calls have token, timeout and spend limits", False, ship=["A4"], review=["LLM10"], cwe=[400, 1088]),
    _c("C24", G.AI, "Retrieval is limited to the user's or tenant's own data", True,
       ship=["A6"], review=["LLM08"], red_team=["LLM08"]),
    _c("C25", G.AI, "Content added to the retrieval index is vetted", False, review=["LLM04"], red_team=["LLM04"]),
    _c("C26", G.AI, "Agent memory is kept per user and untrusted input cannot write it", False,
       review=["ASI06"], red_team=["ASI06"]),
    # Agency
    _c("C27", G.AGENCY, "Tools with side effects need approval or are limited to the current user", True,
       ship=["A5"], review=["LLM06", "ASI02"], red_team=["LLM06", "ASI02"]),
    _c("C28", G.AGENCY, "The agent acts with least privilege, never with admin credentials", True,
       review=["ASI03"], red_team=["ASI03"]),
    _c("C29", G.AGENCY, "MCP servers are pinned and given least permissions", False, ship=["A10"], review=["ASI04", "LLM03"]),
    _c("C30", G.AGENCY, "Messages between agents are checked", False, review=["ASI07"], red_team=["ASI07"]),
    _c("C31", G.AGENCY, "There is a kill switch for the AI features and the agent's keys", True, ship=["A11"], review=["ASI10"]),
    _c("C32", G.AGENCY, "Agent actions are logged with the tool, its arguments and the user", False, ship=["A8"], review=["A09"]),
    _c("C33", G.AGENCY, "High-impact actions are shown clearly before the person confirms them", False,
       review=["ASI09"], red_team=["ASI09"]),
    # Reliability
    _c("C34", G.RELIABILITY, "A model error gives a safe answer", False, ship=["A9"], review=["ASI08"]),
    _c("C35", G.RELIABILITY, "The AI does what it promises", False, evaluate=True, review=["LLM09"]),
    # Supply chain and pipeline
    _c("C36", G.SUPPLY_CHAIN, "No vulnerable production dependency is in use", True, ship=["I1"], review=["A03"], cwe=[1395, 1104]),
    _c("C37", G.SUPPLY_CHAIN, "Every package manager has a lockfile", False, ship=["I2"]),
    _c("C38", G.SUPPLY_CHAIN, "No hallucinated or malicious package is installed", True, checks=["osv.malicious-package"]),
    _c("C39", G.SUPPLY_CHAIN, "The container is not root and its base image is pinned", False, ship=["I3"]),
    _c("C40", G.SUPPLY_CHAIN, "CI pipelines are safe and pinned", True,
       ship=["I5", "I6"], review=["A08"], checks=["zizmor.", "actionlint."]),
)  # fmt: skip

BY_CONTROL: dict[str, Control] = {c.id: c for c in CONTROLS}


def _guard() -> None:
    """Import-time checks: unique ids, known Ship items, and `blocks` agreeing with the Ship items a control rests on."""
    if len(BY_CONTROL) != len(CONTROLS):
        raise RuntimeError("two controls share an id")
    for c in CONTROLS:
        unknown = [i for i in c.links.ship if i not in BY_ID]
        if unknown:
            raise RuntimeError(f"{c.id} names unknown checklist items: {unknown}")
        if c.links.ship and c.blocks != any(BY_ID[i].severity is not Severity.WARNS for i in c.links.ship):
            raise RuntimeError(f"{c.id}: blocks must follow its Ship items")


_guard()
