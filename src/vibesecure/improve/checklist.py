"""Ship's fixed readiness checklist (docs/decisions.md, 2026-11-20: draft 1 approved as is, then the kill switch, secret
rotation, and Supabase and Vercel config added; I4 dropped and
I3, I5, I6 checked by code instead of scanners). Written from scratch; no rules copied from licensed rule sets.

Sections follow public standards: OWASP ASVS and the web Top 10 for web and production config, the OWASP LLM and Agentic
Top 10 for AI controls, our own scanners for infrastructure. The `owasp` ids are the review's (l2/owasp.py). Item ids are
stable: results compare across runs by them, so an item is never renumbered, only added.
"""

from __future__ import annotations

from vibesecure.schema.ship import BlockCondition, ChecklistItem, How, Section, Severity

C, S, U, SB, A = How.CODE, How.SCANNER, How.URL, How.SUPABASE, How.AGENT
BLOCKS, WARNS, BLOCKS_IF = Severity.BLOCKS, Severity.WARNS, Severity.BLOCKS_IF


def _item(id: str, title: str, how: list[How], severity: Severity, owasp: list[str], **extra: object) -> ChecklistItem:
    section = {"W": Section.WEB, "A": Section.AI, "I": Section.INFRA}[id[0]]
    return ChecklistItem.model_validate(
        {"id": id, "section": section, "title": title, "how": how, "severity": severity, "owasp": owasp, **extra}
    )


CHECKLIST: tuple[ChecklistItem, ...] = (
    # Web and production config
    _item("W1", "Debug or dev mode is off in the production config", [C, A], BLOCKS, ["A02"]),
    _item("W2", "No secret in the client bundle or in public env variables", [C], BLOCKS, ["A02"]),
    _item("W3", "`.env` files are kept out of the image and the deploy", [C], WARNS, ["A02"]),
    _item("W4", "HTTPS is enforced and HTTP redirects to it", [U], BLOCKS, ["A04"]),
    _item(
        "W5", "CSP, HSTS, `X-Content-Type-Options` and frame-ancestors are set", [U, C], WARNS, ["A02"],
        note="read from the deployed URL's responses, else from the code that sets them",
    ),
    _item(
        "W6", "CORS never allows credentials with any origin and never echoes the request's origin", [U, C], BLOCKS,
        ["A01", "A02"],
    ),
    _item("W7", "Session cookies are `Secure`, `HttpOnly` and `SameSite`", [U, C], BLOCKS, ["A07"]),
    _item("W8", "`/.env`, `/.git/` and framework debug paths do not answer", [U], BLOCKS, ["A02"]),
    _item("W9", "Source maps are not served publicly", [U], WARNS, ["A02"]),
    _item(
        "W10", "Error pages leak no stack trace", [U], WARNS, ["A02"], note="probed with a request to a missing path only"
    ),
    _item("W11", "Admin and internal routes require auth", [A], BLOCKS, ["A01"]),
    _item("W12", "Login and signup are rate-limited", [A], WARNS, ["A07"]),
    _item(
        "W13", "Every Supabase table has row-level security on, with no policy that lets everyone through", [C, A, SB],
        BLOCKS, ["A01"],
        note="migrations read for an enable-RLS quote per table (`using (true)` counts as off); with a Supabase URL and "
        "anon key, a row-count request per table as the anon user",
    ),
    _item(
        "W14", "vercel.json sets no unsafe headers and rewrites nothing to internal routes", [C, A], WARNS, ["A02"],
    ),
    # AI controls
    _item("A1", "Model API keys are used server-side only", [C], BLOCKS, ["LLM02", "A02"]),
    _item("A2", "No secret is in a system prompt", [C, A], BLOCKS, ["LLM07"]),
    _item(
        "A3", "Public AI endpoints are rate-limited per user or IP", [A], BLOCKS_IF, ["LLM10"],
        block_if=BlockCondition.UNAUTHENTICATED,
    ),
    _item(
        "A4", "Model calls set max tokens and a timeout, and a spending limit where the provider allows one", [A], WARNS,
        ["LLM10"],
    ),
    _item(
        "A5", "Tools with side effects need approval or are limited to the current user", [A], BLOCKS,
        ["LLM06", "ASI02"],
    ),
    _item("A6", "Retrieval is limited to the user's or tenant's own data", [A], BLOCKS, ["LLM08", "A01"]),
    _item(
        "A7", "Model output is never rendered as raw HTML or executed", [A], WARNS, ["LLM05"],
        note="the scan covers the code paths; this asks the agent about the rendering",
    ),
    _item("A8", "Agent actions are logged with the tool, its arguments and the user", [A], WARNS, ["A09"]),
    _item("A9", "A model error or timeout gives a safe answer, not a crash or a leak", [A], WARNS, ["ASI08"]),
    _item("A10", "MCP servers are pinned and given only the permissions they need", [A], WARNS, ["ASI04", "LLM03"]),
    _item(
        "A11", "A tool, an agent or the AI features can be switched off quickly, and the agent's keys revoked", [A],
        BLOCKS_IF, ["ASI10"], block_if=BlockCondition.AGENT_CAN_ACT,
        note="a feature flag or env variable gating the AI routes or tools, a per-tool disable, keys read from the "
        "environment",
    ),
    # Infrastructure
    _item(
        "I1", "No critical or high vulnerability in a production dependency the app uses", [S, A], BLOCKS, ["A03"],
        scanners=["osv-scanner"],
        note="OSV's critical and high hits in production dependencies, each refuted or confirmed by the agent with a "
        "quote; only a confirmed hit blocks, an unsettled one warns",
    ),
    _item("I2", "Every package manager has a lockfile", [C], WARNS, ["A03"]),
    _item("I3", "The container does not run as root and its base image is pinned", [C], WARNS, ["A02"]),
    # I4 (IaC misconfiguration) was dropped on 2026-11-20; its id is not reused.
    _item("I5", "GitHub Actions are free of script injection and `pull_request_target` misuse", [C], BLOCKS, ["A03"]),
    _item("I6", "GitHub Actions are pinned to a commit and given least token permissions", [C], WARNS, ["A03"]),
    _item(
        "I7", "Every key found in git history has been rotated", [S, C], BLOCKS, ["A02"], scanners=["gitleaks"],
        note="the person marks each key rotated (its fingerprint is kept, never the key); a key still in the working "
        "tree fails whatever the mark says; the verdict links to the provider's rotation page",
    ),
)

BY_ID: dict[str, ChecklistItem] = {i.id: i for i in CHECKLIST}
if len(BY_ID) != len(CHECKLIST):  # an import-time guard: two items sharing an id would merge their results
    raise RuntimeError("two checklist items share an id")
