"""Posture's threat model (docs/decisions.md, 2026-11-25): trust boundaries, untrusted inputs and sinks.

Code writes what the other phases already established: the routes the map scan found (entry points), the sites of
dangerous operations the review's inventory listed (`review/sites.json`, by class), and each review finding's checked path
from an input to a sink (flows). The same Sonnet 5.5 run adds the trust boundaries and the untrusted inputs, each with
quotes code finds; it cannot remove or change code's entries.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from pydantic import BaseModel, ConfigDict, ValidationError

from vibesecure.l2.sinks import CLASSES
from vibesecure.l2.verify import Repo as QuoteRepo
from vibesecure.schema.finding import Finding, Layer
from vibesecure.schema.attack import RouteKind, RouteMap
from vibesecure.schema.posture import Boundary, EntryPoint, Flow, FlowStep, Sink, ThreatModel, UntrustedInput
from vibesecure.schema.ship import Quote

MAX_SINKS = 300
MAX_AGENT = 30  # boundaries, and inputs, each


def _json(path: Path) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def entry_points(scan: dict[str, Any]) -> list[EntryPoint]:
    out = []
    for r in scan.get("routes") or []:
        if not isinstance(r, dict) or not r.get("path") or not r.get("file"):
            continue
        try:
            out.append(EntryPoint(method=str(r.get("method") or "ANY"), path=str(r["path"]), file=str(r["file"]), line=int(r.get("line") or 1)))
        except (ValueError, TypeError):
            continue
    return out


def sinks(out_dir: Path) -> list[Sink]:
    raw = _json(out_dir / "review" / "sites.json")
    out = []
    for s in raw if isinstance(raw, list) else []:
        try:
            out.append(Sink(cls=str(s["cls"]), file=str(s["file"]), line=int(s["line"]), code=str(s.get("code") or "")[:200]))
        except (KeyError, TypeError, ValueError):
            continue
    return out[:MAX_SINKS]


def flows(findings: list[Finding]) -> list[Flow]:
    out = []
    for f in findings:
        if f.layer is not Layer.L2:
            continue
        steps = []
        for p in f.attrs.get("path") or []:  # type: ignore[union-attr]
            if isinstance(p, dict) and p.get("file"):
                line = p.get("line")
                steps.append(FlowStep(file=str(p["file"]), line=line if isinstance(line, int) and line > 0 else 1,
                                      quote=str(p.get("quote") or ""), note=str(p.get("note") or "")))  # fmt: skip
        owasp = [str(i) for i in f.attrs.get("owasp") or []]  # type: ignore[union-attr]
        out.append(Flow(finding=f.id, title=f.title, severity=f.severity.value, owasp=owasp, steps=steps))
    return out


def with_routes(tm: ThreatModel, rmap: RouteMap | None) -> ThreatModel:
    """The AI-route classification on top (2026-11-25): each entry point's kind and injection fields, and each ingestion
    route as an untrusted input that reaches a prompt later, quoting the code the classification checked."""
    if rmap is None:
        return tm
    by = {(r.method, r.path): r for r in rmap.routes}
    entries = []
    for e in tm.entry_points:
        r = by.get((e.method.upper(), e.path)) or next((x for x in rmap.routes if x.path == e.path), None)
        entries.append(e.model_copy(update={"kind": r.kind.value, "fields": [f.name for f in r.fields]}) if r else e)
    stored = []
    for r in rmap.routes:
        if r.kind is RouteKind.INGESTION:
            quotes = [Quote(file=q.file, quote=q.quote) for q in [*r.quotes, *(q for f in r.fields for q in f.quotes)]][:5]
            if quotes:
                fields = ", ".join(f.name for f in r.fields)
                stored.append(UntrustedInput(name=f"content stored by {r.method} {r.path}" + (f" ({fields})" if fields else ""),
                                             reaches="a model's prompt later, when the stored content is read back", quotes=quotes, by="code"))  # fmt: skip
    return tm.model_copy(update={"entry_points": entries, "inputs": [*stored, *tm.inputs]})


def from_code(out_dir: Path, scan: dict[str, Any], report: dict[str, Any] | None) -> ThreatModel:
    found = []
    for f in (report or {}).get("findings") or []:
        try:
            found.append(Finding.model_validate(f))
        except ValueError:
            continue
    ran = ((report or {}).get("review") or {}).get("status") == "done"
    listed = sinks(out_dir) if ran else []
    return ThreatModel(entry_points=entry_points(scan), sinks=listed, flows=flows(found) if ran else [], review_ran=ran,
                       sink_classes={c: CLASSES[c][0] for c in sorted({s.cls for s in listed}) if c in CLASSES})  # fmt: skip


def context(tm: ThreatModel) -> dict[str, Any]:
    return {"entry_points": [f"{e.method} {e.path} ({e.file})" for e in tm.entry_points[:100]],
            "sinks": [f"{s.cls}: {s.file}:{s.line}" for s in tm.sinks[:100]]}  # fmt: skip


# --- the agent's additions ------------------------------------------------------------------------------------------


class _Loose(BaseModel):
    model_config = ConfigDict(extra="ignore")


class _Quote(_Loose):
    file: str
    quote: str


class _Boundary(_Loose):
    name: str
    between: str
    quotes: list[_Quote] = []


class _Input(_Loose):
    name: str
    reaches: str = ""
    quotes: list[_Quote] = []


def _checked(repo: QuoteRepo, raw: list[_Quote]) -> tuple[list[Quote], str | None]:
    out = []
    for q in raw[:5]:
        rel = repo.rel(q.file)
        if rel is None or repo.find(rel, q.quote, 0) is None:
            return [], f"the quote is not in {q.file}"
        out.append(Quote(file=rel, quote=q.quote.strip()[:1000]))
    return (out, None) if out else ([], "it needs a quote of the code")


def check(raw: Any, tm: ThreatModel, repo: QuoteRepo) -> ThreatModel:
    data = raw if isinstance(raw, dict) else {}
    dropped: list[dict[str, str]] = []
    bounds: list[Boundary] = []
    inputs: list[UntrustedInput] = []
    for item in (data.get("boundaries") or [])[: MAX_AGENT * 2] if isinstance(data.get("boundaries"), list) else []:
        try:
            b = _Boundary.model_validate(item)
        except ValidationError:
            dropped.append({"part": "boundary", "reason": "not a valid boundary"})
            continue
        quotes, why = _checked(repo, b.quotes)
        if why or not b.name.strip() or not b.between.strip() or len(bounds) >= MAX_AGENT:
            dropped.append({"part": f"boundary {b.name[:60]}", "reason": why or ("no name" if not b.name.strip() else f"more than {MAX_AGENT}")})
            continue
        bounds.append(Boundary(name=b.name.strip()[:200], between=b.between.strip()[:300], quotes=quotes))
    for item in (data.get("inputs") or [])[: MAX_AGENT * 2] if isinstance(data.get("inputs"), list) else []:
        try:
            i = _Input.model_validate(item)
        except ValidationError:
            dropped.append({"part": "input", "reason": "not a valid input"})
            continue
        quotes, why = _checked(repo, i.quotes)
        if why or not i.name.strip() or len(inputs) >= MAX_AGENT:
            dropped.append({"part": f"input {i.name[:60]}", "reason": why or ("no name" if not i.name.strip() else f"more than {MAX_AGENT}")})
            continue
        inputs.append(UntrustedInput(name=i.name.strip()[:200], reaches=i.reaches.strip()[:300], quotes=quotes))
    return tm.model_copy(update={"boundaries": bounds, "inputs": [*tm.inputs, *inputs], "dropped": [*tm.dropped, *dropped]})
