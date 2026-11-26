"""One Ship run, end to end (step 7): `vibesecure ship <scan out> [--url URL] [--supabase-url URL]`.

In order: a snapshot of the code; the items code settles (code_checks, infra); OSV-Scanner for I1; the read-only probe of
the deployed URL and the Supabase row count when they are given; the agent (Sonnet 5.5) for the items only it can answer,
the OSV hits and its concerns; then code's verdict. Everything is saved under `<scan out>/ship/runs/<id>/`. The verdict is
built again whenever the app reads a run (`view`), so a dismissal, a rotation mark or a phase going stale shows at once.

The Supabase anon key is taken from the environment (VIBESECURE_SUPABASE_ANON_KEY) or the command line, used for the row
count and never written to disk. Nothing in the repository is run.
"""

from __future__ import annotations

import json
import os
import re
import sys
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

from vibesecure.attack.store import attacks_dir
from vibesecure.cache import snapshot
from vibesecure.cache.content_hash_cache import default_cache_dir
from vibesecure.cli import agent_runner
from vibesecure.improve import agent, code_checks, infra, probe, supabase
from vibesecure.improve import verdict as rule
from vibesecure.improve.checklist import BY_ID, CHECKLIST
from vibesecure.l0.binaries import Fetcher, download
from vibesecure.l0.coverage import list_files
from vibesecure.l0.scan import L0Result
from vibesecure.l0.types import RAN
from vibesecure.l2.prepare import REDACTED, secret_files
from vibesecure.schema.finding import Finding
from vibesecure.schema.ship import AgentConcern, ItemResult, ItemState, ShipVerdict
from vibesecure.improve.words import count

RUNS = "runs"
RESULT = "result.json"
KEYS = "keys.json"  # the Gitleaks findings I7 reads (redacted by Gitleaks: no key), kept so I7 can be rebuilt on a mark
KEY_ENV = "VIBESECURE_SUPABASE_ANON_KEY"
_RUN_ID = re.compile(r"^\d{8}-\d{6}(-\d+)?$")
_ORDER = {ItemState.FAILED: 0, ItemState.PASSED: 1, ItemState.NOT_APPLICABLE: 2, ItemState.NOT_CHECKED: 3}


class ShipError(ValueError):
    pass


def _scan_inputs(out_dir: Path) -> tuple[Path, list[Finding], bool, list[str]]:
    """(repository, the scan's L0 findings, whether Gitleaks ran, files no agent may read)."""
    try:
        scan = json.loads((out_dir / ".cache" / "scan.json").read_text(encoding="utf-8"))
        saved = json.loads((out_dir / "l0.json").read_text(encoding="utf-8"))
        l0 = L0Result.model_validate({k: v for k, v in saved.items() if k in L0Result.model_fields})
    except (OSError, ValueError, KeyError) as exc:
        raise ShipError(f"{out_dir} is not a finished scan ({exc.__class__.__name__}): scan the project first") from exc
    repo = Path(str(scan["root"])).resolve()
    if not repo.is_dir():
        raise ShipError(f"the scanned project is no longer at {repo}")
    gitleaks = any(r.tool == "gitleaks" and r.status in RAN for r in l0.runs)
    return repo, l0.findings, gitleaks, secret_files(l0.findings)


def combine(item: str, results: list[ItemResult]) -> ItemResult:
    """One result per item from every method that answered. A failure anywhere wins; W5 takes the deployed site's
    headers over the code's when the site answered."""
    if not results:
        return ItemResult(item=item, state=ItemState.NOT_CHECKED, reason="nothing could check it in this run")
    if item == "W5":
        site = [r for r in results if r.by is not None and r.by.value == "url"]
        if site:
            results = site
    best = min(results, key=lambda r: (_ORDER[r.state], not r.blocks))
    if best.state is ItemState.FAILED and any(r.state is ItemState.FAILED and r.blocks for r in results):
        best = best.model_copy(update={"blocks": True})
    return best


def _new_folder(out_dir: Path) -> Path:
    base = out_dir / rule.FOLDER / RUNS
    stamp = time.strftime("%Y%m%d-%H%M%S")
    folder, n = base / stamp, 1
    while folder.exists():
        n += 1
        folder = base / f"{stamp}-{n}"
    folder.mkdir(parents=True)
    return folder


def run(out_dir: Path, url: str | None = None, supabase_url: str | None = None, supabase_key: str | None = None,
        say: Callable[[str], None] = lambda s: print(s, file=sys.stderr, flush=True), cache_dir: Path | None = None,
        fetch: Fetcher = download, exe: str | None = None, agent_args: tuple[str, ...] | None = None,
        get: probe.Fetch = probe.fetch, use_agent: bool | None = None) -> dict[str, Any]:  # fmt: skip
    """Run Ship on a finished scan and save it. `fetch`, `exe`, `agent_args`, `get` and `use_agent` are for tests."""
    started = time.monotonic()
    out_dir = out_dir.resolve()
    if url is not None:
        probe.origin_of(url)  # refuse a bad address before anything runs
    if supabase_url is not None:
        probe.origin_of(supabase_url)
        if not (supabase_key or "").strip():
            raise ShipError(f"give the Supabase anon key (in {KEY_ENV}) with the Supabase URL")
    repo, findings, gitleaks_ran, denied = _scan_inputs(out_dir)
    folder = _new_folder(out_dir)
    snapshot.record(folder, repo)
    code = code_checks.Repo(repo, list_files(repo))
    say(f"  ship: checking {repo.name} for deployment ({len(CHECKLIST)} checks)")

    found: dict[str, list[ItemResult]] = {i.id: [] for i in CHECKLIST}

    def add(r: ItemResult) -> None:
        found[r.item].append(r)

    marks = rule.rotation_marks(out_dir)
    keys = [f for f in findings if f.source_tool == "gitleaks"]
    (folder / KEYS).write_text(json.dumps([f.model_dump(mode="json") for f in keys]), encoding="utf-8")
    for r in (code_checks.w2(code, findings, gitleaks_ran), code_checks.a1(code), code_checks.w3(code), code_checks.i2(code),
              code_checks.i7(keys, gitleaks_ran, marks), code_checks.w5_code(code), code_checks.w6_code(code),
              code_checks.w7_code(code), infra.i3(code), infra.i5(code), infra.i6(code)):  # fmt: skip
        add(r)

    say("  ship: OSV-Scanner for known-vulnerable dependencies...")
    osv = infra.run_osv(repo, folder / "osv", cache_dir or default_cache_dir(), fetch=fetch)
    osv_ran = infra.osv_ran(osv)
    hits = infra.osv_hits(osv.findings)

    if url:
        say(f"  ship: read-only checks of {probe.origin_of(url)}...")
        for r in probe.probe(url, get=get):
            add(r)
    if (no_supabase := code_checks.w13_not_applicable(code)) is not None:
        add(no_supabase)
    tables = code_checks.supabase_tables(code)
    if supabase_url and supabase_key:
        say(f"  ship: counting rows the anon user can read in {count(len(tables), 'Supabase table')}...")
        add(supabase.check(supabase_url, supabase_key, [str(t["table"]) for t in tables], get=get))

    settled = [combine(i, rs) for i, rs in found.items() if rs]
    concerns: list[AgentConcern] = []
    verdicts: list[Any] = []
    explanation, agent_status = "", "not run: Claude Code was not found"
    dropped: list[dict[str, str]] = []
    usage: dict[str, Any] = {}
    if use_agent if use_agent is not None else agent_runner.available("claude-code"):
        ctx = agent.context(hits, {"files": code_checks.supabase_files(code), "tables": tables}, code_checks.vercel_files(code), settled)
        redacted = out_dir / "review" / REDACTED
        checked, outcome, usage = agent.run(folder / "agent", repo, denied, redacted if redacted.is_dir() else None, ctx,
                                            say=say, exe=exe, args=agent_args)  # fmt: skip
        for r in checked.items:
            add(r)
        verdicts, concerns, explanation, dropped = checked.dependencies, checked.concerns, checked.explanation, checked.dropped
        agent_status = "error: " + str(outcome.get("error"))[:300] if "error" in outcome else "done"
        doubted = infra.refutations_code_can_doubt(hits, verdicts, code)
        verdicts = [v for v in verdicts if v not in doubted]
        dropped += [{"part": f"dependency {v.finding[:12]}",
                     "reason": "refutation not believed: the package's name appears in the application's own shipped code"} for v in doubted]  # fmt: skip
    add(infra.i1(osv_ran, hits, verdicts))

    items = [combine(i.id, found[i.id]) for i in CHECKLIST]
    result = {
        "id": folder.name, "project": repo.name, "url": probe.origin_of(url) if url else None,
        "supabase": probe.origin_of(supabase_url) if supabase_url else None,
        "items": [r.model_dump(mode="json") for r in items],
        "concerns": [c.model_dump(mode="json") for c in concerns],
        "explanation": explanation, "dropped": dropped, "agent": agent_status, "model": agent.prompts.MODEL,
        "osv_hits": [{"finding": f.id, "name": f.title, "severity": f.severity.value} for f in hits],
        "osv_ran": osv_ran, "usage": usage, "seconds": round(time.monotonic() - started, 1),
    }  # fmt: skip
    (folder / RESULT).write_text(json.dumps(result, indent=1), encoding="utf-8")
    shown = view(out_dir, folder.name, cache_dir)
    assert shown is not None
    result["verdict_then"] = shown["verdict"]["verdict"]  # for the app's list; opening a run builds the verdict again
    result["repository_only"] = shown["verdict"]["repository_only"]
    (folder / RESULT).write_text(json.dumps(result, indent=1), encoding="utf-8")
    v = shown["verdict"]
    say(f"  ship: {v['verdict'].replace('_', '-')}{' (repository only)' if v['repository_only'] else ''}: "
        f"{count(len(v['rule_blockers']), 'blocker')}, {len(v['agent_blockers'])} from the agent, {len(v['not_checked'])} not checked")  # fmt: skip
    return shown


# --- reading a run, with the verdict built fresh -----------------------------------------------------------------


def _attack_folders(cache_dir: Path | None) -> list[Path]:
    base = attacks_dir(cache_dir)
    return [d for d in base.iterdir() if d.is_dir()] if base.is_dir() else []


def runs(out_dir: Path) -> list[str]:
    base = out_dir / rule.FOLDER / RUNS
    if not base.is_dir():
        return []
    return sorted((d.name for d in base.iterdir() if _RUN_ID.match(d.name) and (d / RESULT).is_file()), reverse=True)


def view(out_dir: Path, run_id: str, cache_dir: Path | None = None) -> dict[str, Any] | None:
    """A saved run with its verdict built now: the person's dismissals and rotation marks applied, I7 rebuilt from the
    saved keys, and the other phases read as they are now. None when there is no such run."""
    if not _RUN_ID.match(run_id):
        return None
    folder = out_dir / rule.FOLDER / RUNS / run_id
    try:
        res = json.loads((folder / RESULT).read_text(encoding="utf-8"))
        keys = [Finding.model_validate(f) for f in json.loads((folder / KEYS).read_text(encoding="utf-8"))]
    except (OSError, ValueError):
        return None
    items = [ItemResult.model_validate(r) for r in res["items"]]
    i7 = next((r for r in items if r.item == "I7"), None)
    if i7 is not None and i7.state is not ItemState.NOT_CHECKED:
        items = [code_checks.i7(keys, True, rule.rotation_marks(out_dir)) if r.item == "I7" else r for r in items]
    concerns = rule.apply_dismissals([AgentConcern.model_validate(c) for c in res["concerns"]], rule.dismissals(out_dir))
    snap = snapshot.load(folder)
    repo = Path(snap.root) if snap else None
    phases = [rule.scan_phase(out_dir), rule.red_team_phase(repo, _attack_folders(cache_dir)) if repo else None, rule.evaluate_phase(out_dir)]
    decided: ShipVerdict = rule.decide(items, concerns, [p for p in phases if p is not None], url_given=bool(res.get("url")),
                                       supabase_given=bool(res.get("supabase")))  # fmt: skip
    marks = {m.fingerprint for m in rule.rotation_marks(out_dir)}
    history = [{"finding": f.id, "rule": f.check_id.removeprefix("gitleaks."), "file": f.evidence.file,
                "commit": str(f.attrs.get("commit") or "")[:12], "rotated": f.id in marks,
                "rotate_at": code_checks.ROTATE.get(f.check_id.removeprefix("gitleaks."))}
               for f in keys if f.attrs.get("in_history")]  # fmt: skip
    titles = {i.id: i.title for i in CHECKLIST}
    return {**res, "items": [{**r.model_dump(mode="json"), "title": titles[r.item], "section": BY_ID[r.item].section.value,
                              "severity": BY_ID[r.item].severity.value} for r in items],
            "concerns": [c.model_dump(mode="json") for c in concerns], "keys": history,
            "verdict": decided.model_dump(mode="json"), "current": snapshot.status(snap)["current"] if snap else False}  # fmt: skip


def supabase_key_from_env() -> str | None:
    return os.environ.get(KEY_ENV) or None


def overview(cache_dir: Path | None) -> list[dict[str, Any]]:
    """Every scanned project with its Ship runs, newest first, as the app's sidebar lists them (the saved verdict only)."""
    from vibesecure.cli import runs as scan_runs

    out = []
    for r in scan_runs.list_runs(cache_dir):
        folder = Path(str(r["path"]))
        listed = []
        for rid in runs(folder):
            try:
                res = json.loads((folder / rule.FOLDER / RUNS / rid / RESULT).read_text(encoding="utf-8"))
            except (OSError, ValueError):
                continue
            listed.append({"id": rid, "verdict": res.get("verdict_then"), "repository_only": res.get("repository_only"),
                           "url": res.get("url")})  # fmt: skip
        out.append({"scan": r["id"], "project": r.get("repo"), "runs": listed})
    return out


def dismiss(out_dir: Path, run_id: str, concern: str, reason: str) -> dict[str, Any]:
    """The person dismisses one of this run's blocking agent concerns, with a reason. Only a blocking concern the run
    really has can be dismissed; the rule's blockers have no such route."""
    shown = view(out_dir, run_id)
    if shown is None or not any(c["id"] == concern and c["blocking"] for c in shown["concerns"]):
        raise ShipError("that run has no such blocking concern")
    rule.dismiss(out_dir, concern, reason)
    return view(out_dir, run_id) or {}


def mark_rotated(out_dir: Path, run_id: str, finding: str) -> dict[str, Any]:
    """The person marks one key from git history as rotated. Only a history key this run lists can be marked."""
    shown = view(out_dir, run_id)
    if shown is None or not any(k["finding"] == finding for k in shown["keys"]):
        raise ShipError("that run lists no such key")
    rule.mark_rotated(out_dir, finding)
    return view(out_dir, run_id) or {}
