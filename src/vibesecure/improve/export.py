"""Posture's Markdown downloads (docs/decisions.md, 2026-11-25): the scorecard with its roadmap, the incident runbook and
the threat model, built by code from a saved run (posture.view), never by an agent. The AI-BOM's download is its
CycloneDX file (aibom.py).

Text that came from the repository or an agent (quotes, notes, titles) is quoted code or plain text here: quotes go in
fenced blocks whose fence is longer than any run of backticks inside, and one-line fields have their line breaks removed.
"""

from __future__ import annotations

import re
from typing import Any

from vibesecure.improve.controls import CONTROLS
from vibesecure.schema.posture import Group

DOCS = ("scorecard", "runbook", "threat-model")  # the published names, as /api/posture/.../<name>.md serves them
_STATE = {"protected": "Protected", "unprotected": "Unprotected", "not_applicable": "Not applicable", "unknown": "Unknown"}
_MARK = {"protected": "✓", "unprotected": "✕", "not_applicable": "–", "unknown": "?"}
_GROUP = {Group.ACCESS: "Access and identity", Group.SECRETS: "Secrets", Group.TRANSPORT: "Transport and production config",
          Group.INJECTION: "Injection and output", Group.AI: "AI inputs and limits", Group.AGENCY: "Agency",
          Group.RELIABILITY: "Reliability", Group.SUPPLY_CHAIN: "Supply chain and pipeline"}  # fmt: skip
_TIER = {1: "Missing, blocks a release", 2: "Missing, warns", 3: "Not known yet"}
_SOURCE = {"ship": "Ship", "review": "Security review", "scan": "Scan", "red_team": "Red team", "evaluate": "Evaluate"}


def _one(text: object, limit: int = 600) -> str:
    """A one-line field: line breaks and runs of spaces collapsed."""
    return " ".join(str(text or "").split())[:limit]


def _code(text: str, lang: str = "") -> list[str]:
    fence = "`" * max(3, 1 + max((len(m) for m in re.findall(r"`+", text)), default=0))
    return [f"{fence}{lang}", text.rstrip("\n"), fence]


def _quotes(quotes: list[dict[str, Any]], indent: str = "") -> list[str]:
    out = []
    for q in quotes:
        out.append(f"{indent}`{_one(q.get('file'), 300)}`")
        out += [indent + line for block in _code(str(q.get("quote") or "")) for line in block.split("\n")]
    return out


def _head(run: dict[str, Any], title: str) -> list[str]:
    return [f"# {title}: {_one(run.get('project'), 200)}", "",
            f"VibeSecure Posture run {run.get('id')}." + ("" if run.get("current") else " The code has changed since this run."), ""]  # fmt: skip


def scorecard(run: dict[str, Any]) -> str:
    card, plan = run["scorecard"], run["roadmap"]
    s = card["score"]
    lines = _head(run, "Security posture")
    pct = "–" if s["percent"] is None else f"{s['percent']}%"
    lines += [f"**Score: {pct}** ({s['protected']} protected, {s['unprotected']} unprotected, {s['unknown']} unknown, "
              f"{s['not_applicable']} not applicable). Protected controls out of all that apply; unknown counts against it.", ""]  # fmt: skip
    if run.get("previous_score") is not None and s["percent"] is not None:
        d = s["percent"] - run["previous_score"]
        lines += [f"Since the last run: {f'{d:+d} points' if d else 'no change'}.", ""]
    since = run.get("since") or {}
    for c in since.get("controls") or []:
        lines.append(f"- {c['control']} {_one(c['title'])}: {_STATE[c['before']].lower()} → {_STATE[c['after']].lower()}")
    if since.get("controls"):
        lines.append("")

    lines += ["## Roadmap", ""]
    if not plan["steps"]:
        lines += ["Nothing is missing or unknown.", ""]
    tier = 0
    for n, st in enumerate(plan["steps"], 1):
        if st["tier"] != tier:
            tier = st["tier"]
            lines += [*([""] if lines[-1] else []), f"### {_TIER[tier]}", ""]
        lines.append(f"{n}. **{' + '.join(st['controls'])}** {_one(' + '.join(st.get('titles') or []))}")
        if st.get("note"):
            lines.append(f"   {_one(st['note'])}")
        lines += _quotes(st.get("quotes") or [], "   ")
        if st.get("settle_by"):
            lines.append(f"   To settle it: {_one('; '.join(st['settle_by']))}.")
    lines += ["", f"Ordered by {'your Claude Code within code’s tiers' if plan['ordered_by'] == 'agent' else 'code'}.", ""]

    lines += ["## Controls", ""]
    by = {c["control"]: c for c in card["controls"]}
    for g in Group:
        lines += [f"### {_GROUP[g]}", ""]
        for ctrl in CONTROLS:
            c = by.get(ctrl.id)
            if ctrl.group is not g or c is None:
                continue
            lines.append(f"- {_MARK[c['state']]} **{ctrl.id}** {_one(ctrl.title)}: {_STATE[c['state']]}")
            for e in c.get("evidence") or []:
                lines.append(f"  - {_SOURCE.get(e['source'], e['source'])} ({e['effect'].replace('_', ' ')}): {_one(e['text'])}"
                             + (f" (`{_one(e['file'], 300)}`)" if e.get("file") else ""))  # fmt: skip
        lines.append("")
    lines += ["## Where the evidence came from", ""]
    lines += [f"- {_SOURCE.get(x['source'], x['source'])}: {x['state'].replace('_', ' ')}" for x in card["sources"]]
    return "\n".join(lines) + "\n"


def runbook(run: dict[str, Any]) -> str:
    book = run.get("runbook") or {}
    lines = _head(run, "Incident runbook")
    lines += ["Keep this where your team will look during an incident.", "", "## Switch it off", ""]
    kill = book.get("kill_switch")
    if kill:
        lines += [f"Ship's check of the kill switch (A11): {kill['state'].replace('_', ' ')}. {_one(kill.get('reason'))}", ""]
    for sw in book.get("switches") or []:
        lines.append(f"- **{_one(sw['feature'], 200)}**: {_one(sw['how'])}" + ("" if sw["exists"] else " (no switch exists yet)"))
        lines += _quotes(sw.get("quotes") or [], "  ")
    if not book.get("switches"):
        lines.append("No AI feature has its switch named yet.")
    lines += ["", "## Keys to rotate", ""]
    for k in book.get("keys") or []:
        if k["source"] == "gitleaks":
            where = "committed, still in git history" if k.get("in_history") else "committed, in the code now"
            lines.append(f"- **{_one(k['name'], 200)}** ({where}) in `{_one(k.get('file'), 300)}`"
                         + (f". Rotate it at {k['rotate_at']}" if k.get("rotate_at") else ". Rotate it at the provider that issued it"))  # fmt: skip
        else:
            lines.append(f"- **{_one(k['name'], 200)}**" + (f" ({_one(k['service'], 100)})" if k.get("service") else "")
                         + (f", declared or first read in `{_one(k.get('file'), 300)}`" if k.get("file") else ""))  # fmt: skip
            lines += _quotes(k.get("used_in") or [], "  ")
    if not book.get("keys"):
        lines.append("No committed key and no secret-looking env variable was found.")
    lines += ["", "Rotate a key at its provider first, then replace it where the app reads it. Never paste a key into a ticket or chat."]
    return "\n".join(lines) + "\n"


def threat_model(run: dict[str, Any]) -> str:
    tm = run.get("threat_model") or {}
    lines = _head(run, "Threat model")
    lines += ["## Trust boundaries", ""]
    for b in tm.get("boundaries") or []:
        lines.append(f"- **{_one(b['name'], 200)}**: {_one(b['between'], 300)}")
        lines += _quotes(b.get("quotes") or [], "  ")
    if not tm.get("boundaries"):
        lines.append("None named yet.")
    lines += ["", "## Untrusted inputs", ""]
    for i in tm.get("inputs") or []:
        lines.append(f"- **{_one(i['name'], 200)}**" + (f", reaches {_one(i['reaches'], 300)}" if i.get("reaches") else ""))
        lines += _quotes(i.get("quotes") or [], "  ")
    if not tm.get("inputs"):
        lines.append("None named yet.")
    lines += ["", "## Entry points", ""]
    lines += [f"- `{_one(e['method'], 20)} {_one(e['path'], 300)}` in `{_one(e['file'], 300)}:{e['line']}`"
              + (f" ({_one(e['kind'], 20).replace('_', ' ')}" + (f"; reaches a prompt: {_one(', '.join(e.get('fields') or []), 200)}" if e.get("fields") else "") + ")" if e.get("kind") else "")
              for e in tm.get("entry_points") or []]  # fmt: skip
    if not tm.get("entry_points"):
        lines.append("The scan found no route.")
    ran = tm.get("review_ran")
    lines += ["", "## Paths the security review proved", ""]
    for f in tm.get("flows") or []:
        lines.append(f"- **{_one(f['title'], 200)}** ({f['severity']}" + (f", {', '.join(f['owasp'])}" if f.get("owasp") else "") + ")")
        for n, st in enumerate(f.get("steps") or [], 1):
            lines.append(f"  {n}. `{_one(st['file'], 300)}:{st['line']}`" + (f": {_one(st['note'])}" if st.get("note") else ""))
    if not tm.get("flows"):
        lines.append("None." if ran else "The security review has not run on this scan.")
    lines += ["", "## Sinks", ""]
    classes = tm.get("sink_classes") or {}
    by: dict[str, list[dict[str, Any]]] = {}
    for s in tm.get("sinks") or []:
        by.setdefault(s["cls"], []).append(s)
    for cls, rows in by.items():
        lines.append(f"- **{cls}** ({len(rows)}): {_one(classes.get(cls, ''), 300)}")
        lines += [f"  - `{_one(s['file'], 300)}:{s['line']}`" for s in rows]
    if not by:
        lines.append("None listed." if ran else "The security review has not run on this scan.")
    return "\n".join(lines) + "\n"


def markdown(run: dict[str, Any], doc: str) -> str:
    return {"scorecard": scorecard, "runbook": runbook, "threat-model": threat_model}[doc](run)
