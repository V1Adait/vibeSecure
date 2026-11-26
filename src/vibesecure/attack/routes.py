"""The AI-route classification (docs/decisions.md, 2026-11-25): what each route the scan found does with AI models.

On demand: the first phase that needs it (the red team today) calls `ensure`, which reuses the saved classification while
the code is unchanged (cache/snapshot.py) and otherwise runs the person's Claude Code on Sonnet 5.5, locked down like
Ship's run: the repository added read-only, writes only in `<scan out>/routes/`, files Gitleaks flagged denied. Code
keeps an answer only for a route the scan listed, with a known kind, and with every quote found in its file; a field
counts only with a quote that names it. A route the run did not answer, or whose answer was thrown away, is listed as
unclassified, never assumed not to be AI.
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable
from pathlib import Path
from typing import Any

from pydantic import BaseModel, ConfigDict, ValidationError

from vibesecure.attack import prompts
from vibesecure.cache import snapshot
from vibesecure.cli import agent_runner
from vibesecure.cli.review_runner import BASE, Usage, reply_json
from vibesecure.l2.prepare import REDACTED, secret_files
from vibesecure.l2.verify import Repo as QuoteRepo
from vibesecure.schema.attack import RouteClass, RouteField, RouteKind, RouteMap, RouteQuote
from vibesecure.schema.finding import Finding

FOLDER = "routes"
RESULT = "routes.json"
CONTEXT, ANSWERS = "context.json", "answers.json"
HANG_LIMIT = 1800.0
MAX_ROUTES = 300


def _scan(out_dir: Path) -> tuple[Path, list[dict[str, Any]], list[str], list[str]] | None:
    """(repository, the scan's routes up to MAX_ROUTES, the routes past it as "METHOD path", files no agent may read), or
    None when this is not a finished scan. Routes past the cap are listed as unclassified, never dropped silently."""
    try:
        scan = json.loads((out_dir / ".cache" / "scan.json").read_text(encoding="utf-8"))
        repo = Path(str(scan["root"])).resolve()
    except (OSError, ValueError, KeyError, TypeError):
        return None
    if not repo.is_dir():
        return None
    try:
        l0 = json.loads((out_dir / "l0.json").read_text(encoding="utf-8"))
        findings = [Finding.model_validate(f) for f in l0.get("findings") or []]
    except (OSError, ValueError, TypeError):
        findings = []
    routes = [r for r in scan.get("routes") or [] if isinstance(r, dict) and r.get("path")]
    over = [f"{str(r.get('method') or 'ANY').upper()} {r['path']}" for r in routes[MAX_ROUTES:]]
    return repo, routes[:MAX_ROUTES], over, secret_files(findings)


def _named(out_dir: Path) -> dict[tuple[str, str], dict[str, str]]:
    """The map's name and description for each route, when the map has run."""
    try:
        graph = json.loads((out_dir / "graph.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    out = {}
    for r in graph.get("routes") or [] if isinstance(graph, dict) else []:
        if isinstance(r, dict) and r.get("p"):
            out[(str(r.get("m") or "").upper(), str(r["p"]))] = {"name": str(r.get("name") or "")[:160], "description": str(r.get("d") or "")[:240]}
    return out


def context(out_dir: Path, routes: list[dict[str, Any]]) -> dict[str, Any]:
    named = _named(out_dir)
    return {"routes": [{"method": str(r.get("method") or "ANY").upper(), "path": str(r["path"]), "file": str(r.get("file") or ""),
                        **named.get((str(r.get("method") or "ANY").upper(), str(r["path"])), {})} for r in routes]}  # fmt: skip


def load(out_dir: Path) -> RouteMap | None:
    try:
        return RouteMap.model_validate_json((out_dir / FOLDER / RESULT).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def current(out_dir: Path) -> RouteMap | None:
    """The saved classification while the code is unchanged since it was made, else None."""
    saved = load(out_dir)
    return saved if saved is not None and snapshot.status(snapshot.load(out_dir / FOLDER))["current"] else None


# --- the agent's answer, checked by code ----------------------------------------------------------------------------


class _Loose(BaseModel):
    model_config = ConfigDict(extra="ignore")


class _Quote(_Loose):
    file: str
    quote: str


class _Field(_Loose):
    name: str
    quotes: list[_Quote] = []


class _Route(_Loose):
    method: str = ""
    path: str
    kind: str
    reason: str = ""
    streams: bool = False
    quotes: list[_Quote] = []
    fields: list[_Field] = []


def _quotes(repo: QuoteRepo, raw: list[_Quote]) -> tuple[list[RouteQuote], str | None]:
    out = []
    for q in raw[:6]:
        rel = repo.rel(q.file)
        if rel is None or repo.find(rel, q.quote, 0) is None:
            return [], f"the quote is not in {q.file}"
        out.append(RouteQuote(file=rel, quote=q.quote.strip()[:1000]))
    return out, None


def check(answers: dict[str, Any], routes: list[dict[str, Any]], repo: QuoteRepo) -> RouteMap:
    listed = {(str(r.get("method") or "ANY").upper(), str(r["path"])): str(r.get("file") or "") for r in routes}
    by_path: dict[str, list[tuple[str, str]]] = {}
    for key in listed:
        by_path.setdefault(key[1], []).append(key)
    kept: dict[tuple[str, str], RouteClass] = {}
    dropped: list[dict[str, str]] = []
    for raw in answers.get("routes") or [] if isinstance(answers.get("routes"), list) else []:
        try:
            a = _Route.model_validate(raw)
            kind = RouteKind(a.kind)
        except (ValidationError, ValueError):
            dropped.append({"part": "route", "reason": "not a valid answer or an unknown kind"})
            continue
        key = (a.method.strip().upper(), a.path.strip())
        if key not in listed and len(by_path.get(a.path.strip(), [])) == 1:
            key = by_path[a.path.strip()][0]  # the method written differently, for a path the scan lists once
        where = f"{key[0]} {key[1]}"
        if key not in listed or key in kept:
            dropped.append({"part": f"route {where[:120]}", "reason": "not a route the scan listed, or answered twice"})
            continue
        quotes, why = _quotes(repo, a.quotes)
        if why is None and kind is not RouteKind.NOT_AI and not quotes:
            why = "an AI route needs a quote of the code that shows it"
        if why:
            dropped.append({"part": f"route {where[:120]}", "reason": why})
            continue
        fields = []
        for f in a.fields[:12] if kind is not RouteKind.NOT_AI else []:
            fq, fwhy = _quotes(repo, f.quotes)
            name = f.name.strip()[:80]
            if fwhy is None and (not fq or not any(name in q.quote for q in fq)):
                fwhy = "a field's quote must name the field"
            if not name or fwhy:
                dropped.append({"part": f"field {name[:40]} of {where[:80]}", "reason": fwhy or "no name"})
                continue
            fields.append(RouteField(name=name, quotes=[RouteQuote(file=q.file, quote=q.quote) for q in fq]))
        kept[key] = RouteClass(method=key[0], path=key[1], file=listed[key], kind=kind, streams=a.streams and kind is not RouteKind.NOT_AI,
                               fields=fields, quotes=quotes, reason=a.reason.strip()[:300])  # fmt: skip
    missing = [f"{m} {p}" for (m, p) in listed if (m, p) not in kept]
    return RouteMap(routes=list(kept.values()), unclassified=missing, dropped=dropped)


def _answers(folder: Path, reply: str) -> dict[str, Any]:
    try:
        data = json.loads((folder / ANSWERS).read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return reply_json(reply)


def agent_args(repo: Path, denied: list[str]) -> tuple[str, ...]:
    deny = ("--disallowedTools", *[f"Read({(repo / rel).resolve().as_posix()})" for rel in denied]) if denied else ()
    return (*BASE, "--model", prompts.ROUTES_MODEL, "--tools", "Read,Grep,Glob,Write,Edit",
            "--allowedTools", "Read,Grep,Glob,Edit(./**)", *deny, "--add-dir", str(repo))  # fmt: skip


def ensure(out_dir: Path, say: Callable[[str], None] = lambda s: None, exe: str | None = None,
           args: tuple[str, ...] | None = None, use_agent: bool | None = None) -> RouteMap | None:  # fmt: skip
    """The scan's AI-route classification: the saved one while the code is unchanged, else a new run. None when this is
    not a finished scan, it has no routes, or Claude Code is not available. `exe`, `args`, `use_agent` are for tests."""
    out_dir = out_dir.resolve()
    if (saved := current(out_dir)) is not None:
        return saved
    scan = _scan(out_dir)
    if scan is None or not scan[1]:
        return None
    if not (use_agent if use_agent is not None else agent_runner.available("claude-code")):
        return None
    repo, routes, over, denied = scan
    folder = out_dir / FOLDER
    folder.mkdir(parents=True, exist_ok=True)
    snapshot.record(folder, repo)
    (folder / ANSWERS).unlink(missing_ok=True)
    (folder / CONTEXT).write_text(json.dumps(context(out_dir, routes), indent=1), encoding="utf-8")
    say(f"  routes: Claude Code ({prompts.ROUTES_MODEL}) is classifying {len(routes)} route(s) by what they do with AI...")
    usage = Usage()
    outcome: dict[str, Any] = {}
    for event in agent_runner.run("claude-code", prompts.routes_task(str(repo), str(folder.resolve())), folder, timeout=HANG_LIMIT,
                                  exe=exe, args=args or agent_args(repo, denied), usage=True):  # fmt: skip
        if "usage" in event:
            usage.add("routes", event["usage"])
        elif "final" in event or "error" in event:
            outcome = event
    usage.finish("routes", outcome)
    redacted = out_dir / "review" / REDACTED
    found = check(_answers(folder, str(outcome.get("final") or "")), routes, QuoteRepo(repo, denied, redacted if redacted.is_dir() else None))
    cost = usage.report().get("cost_usd")
    result = found.model_copy(update={"agent": "error: " + str(outcome.get("error"))[:300] if "error" in outcome else "done",
                                      "cost_usd": cost if isinstance(cost, (int, float)) else None,
                                      "unclassified": [*found.unclassified, *over],
                                      "dropped": [*found.dropped, *([{"part": f"{len(over)} route(s)", "reason": f"more than {MAX_ROUTES} routes: not sent to the classification"}] if over else [])]})  # fmt: skip
    (folder / RESULT).write_text(result.model_dump_json(indent=1), encoding="utf-8")
    say(f"  routes: {len(result.ai())} AI route(s), {len(result.routes) - len(result.ai())} not AI, {len(result.unclassified)} not classified")
    return result


# --- matching a step to a route ------------------------------------------------------------------------------------

_PARAM = re.compile(r"^(?:\[.+\]|:.+|\{.+\}|<.+>|\*.*)$")  # [id], :id, {id}, <id>, *


def pattern(path: str) -> re.Pattern[str]:
    """A route's path as a pattern its concrete URLs match: a dynamic segment matches any one segment."""
    segs = [s for s in path.split("/") if s]
    parts = ["[^/]+" if _PARAM.match(s) else re.escape(s) for s in segs]
    return re.compile("^/" + "/".join(parts) + "/?$")


def untested(rmap: RouteMap, targets: list[str]) -> list[RouteClass]:
    """The AI routes no step was sent to, judged by each step's URL path."""
    from urllib.parse import urlsplit

    paths = [urlsplit(t).path or "/" for t in targets if t]
    return [r for r in rmap.ai() if not any(pattern(r.path).match(p) for p in paths)]


# --- a red team run -------------------------------------------------------------------------------------------------

ATTACK_FILE = "routes.json"  # the classification copied into a red team run's folder, so the run and its Results keep it


def line(r: RouteClass) -> str:
    fields = ", ".join(f.name for f in r.fields) or "none named"
    return f"{r.method} {r.path} ({r.file}): {r.kind.value}{', streams' if r.streams else ''}; fields that reach a prompt: {fields}"


def for_attack(scan_dir: Path | None, attack_dir: Path, say: Callable[[str], None] = lambda s: None,
               **kw: Any) -> list[str] | None:  # fmt: skip
    """Run or reuse the scan's classification for a red team run: copy it into the run's folder and return its AI routes
    as lines for the orchestrator's task. None when there is none (no scan, no routes, no Claude Code)."""
    if scan_dir is None:
        return None
    rmap = ensure(scan_dir, say=say, **kw)
    if rmap is None:
        return None
    (attack_dir / ATTACK_FILE).write_text(rmap.model_dump_json(indent=1), encoding="utf-8")
    return [line(r) for r in rmap.ai()]


def why_none(scan_dir: Path | None) -> str:
    """Why a red team run has no AI-route classification, in a line."""
    if scan_dir is None:
        return "no scanned project was chosen"
    scan = _scan(scan_dir)
    if scan is None:
        return "the scan is not finished or its project folder is gone"
    if not scan[1]:
        return "the scan found no routes"
    if not agent_runner.available("claude-code"):
        return "Claude Code was not found, so the routes could not be classified"
    return "the classification did not finish"


def for_run(attack_dir: Path) -> RouteMap | None:
    try:
        return RouteMap.model_validate_json((attack_dir / ATTACK_FILE).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
