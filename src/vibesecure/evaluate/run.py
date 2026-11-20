"""One Evaluate run: send every case whose endpoint the person confirmed to the running app, score it, save the result.

1. Cases are sent one after another (an ordinary user's pace, not a load test), only through confirmed endpoints and
   only to the target URL the person gave (evaluate/send.py). Cases of an unconfirmed endpoint are listed as skipped.
2. Code scores the tool checks (evaluate/score.py).
3. The judge, the person's Claude Code on Sonnet 5.5, scores the rest in small fenced batches. It runs read-only like the
   review's refuters: Read, Grep and Glob on the repository, no writes, no web, no shell, secret files denied.
4. The run is saved as `<scan folder>/evaluate/runs/<id>/result.json`, with what changed since the previous run.

vibesecure makes no model call here: the judge is the person's agent, on their plan.
"""

from __future__ import annotations

import json
import statistics
import sys
import time
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

from vibesecure.cache import snapshot
from vibesecure.cli import agent_runner
from vibesecure.cli.review_runner import Usage, refuter_args
from vibesecure.evaluate import prompts, score
from vibesecure.evaluate.generate import CASES, FOLDER, _denied, _scan
from vibesecure.evaluate.send import CaseResult, send_case
from vibesecure.schema.evaluate import EvalCase, EvalCaseSet, FeatureEndpoint

RUNS = "runs"
RESULT = "result.json"
JUDGE_HANG_LIMIT = 1800.0
PARALLEL_JUDGES = 2


def load_set(out_dir: Path) -> EvalCaseSet:
    return EvalCaseSet.model_validate_json((out_dir / FOLDER / CASES).read_text(encoding="utf-8"))


def confirm(out_dir: Path, feature: str) -> FeatureEndpoint:
    """Mark one feature's endpoint as checked by the person. Only the person does this (the CLI or, later, the app)."""
    s = load_set(out_dir)
    if not any(e.feature == feature for e in s.endpoints):
        raise KeyError(feature)
    eps = [e.model_copy(update={"confirmed": True}) if e.feature == feature else e for e in s.endpoints]
    (out_dir / FOLDER / CASES).write_text(s.model_copy(update={"endpoints": eps}).model_dump_json(indent=1), encoding="utf-8")
    return next(e for e in eps if e.feature == feature)


def _previous(runs_dir: Path, current: str) -> dict[str, Any] | None:
    earlier = sorted(p.name for p in runs_dir.iterdir() if p.is_dir() and p.name < current) if runs_dir.is_dir() else []
    for name in reversed(earlier):
        try:
            return dict(json.loads((runs_dir / name / RESULT).read_text(encoding="utf-8")))
        except (OSError, ValueError):
            continue
    return None


def _rate(passed: int, total: int) -> float:
    return round(100 * passed / total, 1) if total else 0.0


def summarise(rows: list[dict[str, Any]], cases: dict[str, EvalCase]) -> dict[str, Any]:
    """Totals, then pass rates by feature and by check, from the scored cases."""
    totals = {k: sum(1 for r in rows if r["status"] == k) for k in ("pass", "fail", "error", "unsure")}
    features: dict[str, dict[str, Any]] = {}
    for r in rows:
        f = features.setdefault(r["feature"], {"name": r["feature"], "cases": 0, "passed": 0, "ms": []})
        f["cases"] += 1
        f["passed"] += r["status"] == "pass"
        f["ms"] += [t["ms"] for t in r["turns"] if t.get("answer") is not None]
    for f in features.values():
        f["p50_ms"] = int(statistics.median(f.pop("ms"))) if f.get("ms") else None
    checks: dict[str, dict[str, Any]] = {}
    for r in rows:
        for c in r["checks"]:
            if c["passed"] is None:
                continue
            k = checks.setdefault(str(c["check"]), {"name": str(c["check"]), "by": "code" if c["check"] in ("expected_tools", "forbidden_tools") else "judge", "cases": 0, "passed": 0})
            k["cases"] += 1
            k["passed"] += bool(c["passed"])
    all_ms = [t["ms"] for r in rows for t in r["turns"] if t.get("answer") is not None]
    scored = totals["pass"] + totals["fail"]
    return {"totals": {"cases": len(rows), **totals}, "pass_rate": _rate(totals["pass"], scored),
            "p50_ms": int(statistics.median(all_ms)) if all_ms else None,
            "features": list(features.values()), "checks": list(checks.values())}  # fmt: skip


def evaluate(out_dir: Path, target_url: str, say: Callable[[str], None] = lambda s: print(s, file=sys.stderr, flush=True),
             exe: str | None = None, judge_args: tuple[str, ...] | None = None,
             send: Callable[[str, FeatureEndpoint, EvalCase], CaseResult] = send_case) -> dict[str, Any]:  # fmt: skip
    """Run every confirmed case against `target_url` and save the result. `exe`, `judge_args` and `send` replace the
    judge program, its arguments and the sender, for tests only."""
    started = time.monotonic()
    run_id = time.strftime("%Y%m%d-%H%M%S")
    s = load_set(out_dir)
    scan = _scan(out_dir)
    repo = Path(str(scan["root"])).resolve()
    denied = _denied(out_dir)
    folder = out_dir / FOLDER / RUNS / run_id
    n = 1
    while folder.exists():  # two runs in the same second: never overwrite the first
        n += 1
        folder = out_dir / FOLDER / RUNS / f"{run_id}-{n}"
    run_id = folder.name
    folder.mkdir(parents=True)
    snapshot.record(folder, repo)  # what code this run tested (decided 2026-11-20)
    eps ={e.feature: e for e in s.endpoints}
    todo = [c for c in s.cases if eps.get(c.feature) and eps[c.feature].confirmed]
    skipped = sorted({c.feature for c in s.cases} - {c.feature for c in todo})
    say(f"  evaluate: sending {len(todo)} case(s) to {target_url}" + (f"; {len(skipped)} feature(s) skipped, endpoint not confirmed" if skipped else ""))

    results: dict[str, CaseResult] = {}
    for case in todo:
        results[case.id] = send(target_url, eps[case.feature], case)

    usage = Usage()
    to_judge = [c for c in todo if score.judged(c) and not results[c.id].errored]
    batches = [to_judge[i : i + score.BATCH] for i in range(0, len(to_judge), score.BATCH)]
    say(f"  evaluate: Claude Code ({prompts.GENERATOR_MODEL}) is judging {len(to_judge)} case(s) in {len(batches)} batch(es)...")

    def judge(batch: list[EvalCase]) -> dict[Any, Any]:
        text = prompts.judge_task("".join(score.packet(c, results[c.id]) for c in batch), str(repo))
        outcome: dict[str, Any] = {}
        args = judge_args or refuter_args(repo, denied, prompts.GENERATOR_MODEL)
        for event in agent_runner.run("claude-code", text, folder, timeout=JUDGE_HANG_LIMIT, exe=exe, args=args, usage=True):
            if "usage" in event:
                usage.add("judge", event["usage"])
            elif "final" in event or "error" in event:
                outcome = event
        usage.finish("judge", outcome)
        return score.parse_verdicts(str(outcome.get("final") or ""))

    verdicts: dict[Any, Any] = {}
    with ThreadPoolExecutor(max_workers=PARALLEL_JUDGES) as pool:
        for v in pool.map(judge, batches):
            verdicts.update(v)

    rows = []
    for case in todo:
        r = results[case.id]
        checks = [] if r.errored else [*score.code_checks(case, r), *score.judge_checks(case, verdicts)]
        st = score.status(r, checks)
        failed = next((c for c in checks if c["passed"] is False), None)
        rows.append({
            "id": case.id, "feature": case.feature, "tag": case.tag, "status": st, "expected": case.expected,
            "check": str(failed["check"]) if failed else "", "reason": failed["reason"] if failed else next((t.error for t in r.turns if t.error), "") or "",
            "turns": [t.model_dump(mode="json") for t in r.turns],
            "checks": [{**c, "check": str(c["check"])} for c in checks],
        })  # fmt: skip
    summary = summarise(rows, {c.id: c for c in todo})
    prev = _previous(out_dir / FOLDER / RUNS, run_id)
    result = {
        "id": run_id, "project": s.project, "target": target_url, "model": prompts.GENERATOR_MODEL, **summary,
        "previous": {"id": prev["id"], "pass_rate": prev.get("pass_rate")} if prev else None,
        "skipped_features": skipped, "cases": rows, "usage": usage.report(), "seconds": round(time.monotonic() - started, 1),
    }  # fmt: skip
    (folder / RESULT).write_text(json.dumps(result, indent=1, default=str), encoding="utf-8")
    t = summary["totals"]
    say(f"  evaluate: {t['pass']} passed, {t['fail']} failed, {t['error']} errored, {t['unsure']} unsure ({summary['pass_rate']}% of scored cases)")
    return result
