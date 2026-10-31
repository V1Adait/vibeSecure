"""The `bench` command line. See bench/README.md."""

import argparse
import csv
import json
import statistics
import sys
import time
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from bench.claims import Claim, read_claims
from bench.corpus import RESULTS_FILE, Corpus, Entry, HeldOutError, guard_split, load_corpus, save_corpus, source_dir
from bench.fetch import FetchError, fetch_entry
from bench.keys import changed_functions
from bench.run import load_run, run, run_dir
from bench.sample import draw, precision, write_sample
from bench.score import RunScore, decision_key, load_decisions, save_decision, score_run
from bench.stability import compare

RESULT_COLUMNS = ["date", "run", "mode", "split", "evidence", "cache", "entries", "scans_failed", "items", "location_recall",
                  "confirmed_recall", "borderline_pending", "precision", "seconds_total", "seconds_median", "cost_usd", "note"]


def _entries(corpus: Corpus, args: argparse.Namespace) -> list[Entry]:
    return corpus.chosen(args.split, args.release, args.id)


def cmd_fetch(args: argparse.Namespace) -> int:
    corpus = load_corpus()
    failed = 0
    for e in _entries(corpus, args):
        try:
            paths = fetch_entry(e, force=args.force)
            print(f"{e.id}: {', '.join(str(p) for p in paths)}")
        except FetchError as exc:
            failed += 1
            print(f"{e.id}: FAILED {exc}", file=sys.stderr)
    return 1 if failed else 0


def cmd_keys(args: argparse.Namespace) -> int:
    """Fill each advisory entry's key locations from its fix commit. Hand keys are left alone."""
    corpus = load_corpus()
    changed = 0
    for e in _entries(corpus, args):
        if e.fix_commit is None:
            continue
        pre, fix = source_dir(e.repo, e.pre_fix_commit), source_dir(e.repo, e.fix_commit)
        if not (pre.is_dir() and fix.is_dir()):
            print(f"{e.id}: not fetched", file=sys.stderr)
            continue
        locs = changed_functions(pre, fix)
        for item in e.items:
            if not item.locations or args.force:
                item.locations = locs
                changed += 1
        print(f"{e.id}: {len(locs)} location(s): {', '.join(locs[:6])}{' ...' if len(locs) > 6 else ''}")
    if changed:
        save_corpus(corpus)
    return 0


def _claims_for(meta: dict[str, Any], rdir: Path) -> dict[str, list[Claim] | None]:
    out: dict[str, list[Claim] | None] = {}
    for rec in meta["entries"]:
        eid = rec["entry"]
        ok = rec.get("exit") in (0, 1)
        try:
            out[eid] = read_claims(str(meta["mode"]), rdir / eid, Path(rec["source"])) if ok else None
        except (OSError, ValueError, KeyError):
            out[eid] = None
    return out


def _score(run_id: str, release: bool) -> tuple[dict[str, Any], RunScore, dict[str, list[Claim] | None]]:
    meta = load_run(run_id)
    guard_split(str(meta.get("split", "")), release)
    corpus = load_corpus()
    entries = [corpus.get(str(r["entry"])) for r in meta["entries"]]
    rdir = run_dir(run_id)
    claims = _claims_for(meta, rdir)
    return meta, score_run(entries, claims, load_decisions(rdir)), claims


def _print_score(meta: dict[str, Any], s: RunScore) -> None:
    split = meta.get("split")
    print(f"run {meta['run']} ({meta['mode']}, split {split}{', DEVELOPMENT ONLY, not evidence' if split == 'spent' else ''})")
    for i in s.items:
        mark = "confirmed" if i.confirmed else "location only" if i.location_hit else "missed"
        print(f"  {i.entry}/{i.item}: {mark}{f' ({i.pending} borderline to decide)' if i.pending and not i.confirmed else ''}")
        if not i.confirmed:
            for n, c in enumerate(i.borderline):
                print(f"      [{n}] {c.location}: {c.text[:200]}")
    if s.missing:
        print(f"  scan failed or unreadable (counted as missed): {', '.join(s.missing)}")
    print(f"  location recall {s.location_recall:.0%}, confirmed recall {s.confirmed_recall:.0%} of {len(s.items)} item(s); "
          f"{s.pending} borderline claim(s) waiting for a decision (`bench decide`)")


def _append_row(meta: dict[str, Any], s: RunScore, note: str) -> None:
    recs: list[dict[str, Any]] = meta["entries"]
    secs = [r["seconds"] for r in recs if isinstance(r.get("seconds"), (int, float))]
    costs = [r["cost_usd"] for r in recs if isinstance(r.get("cost_usd"), (int, float))]
    caches = {r.get("cache") for r in recs if r.get("cache")}
    row = {
        "date": time.strftime("%Y-%m-%d"), "run": meta["run"], "mode": meta["mode"], "split": meta.get("split"),
        "evidence": "no" if meta.get("split") == "spent" else "yes", "cache": caches.pop() if len(caches) == 1 else "mixed",
        "entries": len(recs), "scans_failed": len(s.missing), "items": len(s.items),
        "location_recall": round(s.location_recall, 3), "confirmed_recall": round(s.confirmed_recall, 3),
        "borderline_pending": s.pending, "precision": "", "seconds_total": round(sum(secs), 1),
        "seconds_median": round(statistics.median(secs), 1) if secs else "", "cost_usd": round(sum(costs), 4),
        "note": note or meta.get("note", ""),
    }
    new = not RESULTS_FILE.exists()
    with RESULTS_FILE.open("a", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=RESULT_COLUMNS)
        if new:
            w.writeheader()
        w.writerow(row)


def cmd_run(args: argparse.Namespace) -> int:
    corpus = load_corpus()
    entries = _entries(corpus, args)
    if not entries:
        print("no approved entries in that split", file=sys.stderr)
        return 1
    run_id = args.run_id or time.strftime(f"%Y%m%d-%H%M%S-{args.mode}-{args.split}")
    rdir = run(entries, args.mode, run_id, jobs=args.jobs, max_cost=args.max_cost, warm_from=args.warm_from, note=args.note,
               extra=args.scan_arg, split=args.split)
    print(f"run written: {rdir}")
    meta, s, _ = _score(run_id, args.release)
    _print_score(meta, s)
    if not args.no_table:
        _append_row(meta, s, args.note)
    return 0


def cmd_score(args: argparse.Namespace) -> int:
    meta, s, _ = _score(args.run, args.release)
    _print_score(meta, s)
    if args.table:
        _append_row(meta, s, args.note)
    return 0


def cmd_decide(args: argparse.Namespace) -> int:
    meta, s, _ = _score(args.run, args.release)
    entry, _, item = args.item.partition("/")
    for i in s.items:
        if i.entry == entry and i.item == item:
            if not 0 <= args.claim < len(i.borderline):
                print(f"no borderline claim [{args.claim}] for {args.item}", file=sys.stderr)
                return 1
            save_decision(run_dir(args.run), decision_key(entry, item, i.borderline[args.claim]), args.answer == "yes")
            print(f"recorded: {args.item} [{args.claim}] = {args.answer}")
            return 0
    print(f"no item {args.item} in run {args.run}", file=sys.stderr)
    return 1


def cmd_sample(args: argparse.Namespace) -> int:
    pool: list[tuple[str, str, Claim]] = []
    for run_id in args.runs:
        meta, _, claims = _score(run_id, args.release)
        pool += [(run_id, eid, c) for eid, cs in claims.items() for c in (cs or [])]
    picked = draw(pool, args.n, args.seed)
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    write_sample(picked, out / "sample.csv", out / "sample-key.json")
    print(f"{len(picked)} claim(s) of {len(pool)} written to {out / 'sample.csv'}; fill the `label` column (real, false, unsure), "
          f"then run `bench label {out}`. Do not open sample-key.json before labelling.")
    return 0


def cmd_label(args: argparse.Namespace) -> int:
    out = Path(args.folder)
    result = precision(out / "sample.csv", out / "sample-key.json")
    print(json.dumps(result, indent=1))
    (out / "precision.json").write_text(json.dumps(result, indent=1), encoding="utf-8")
    return 0


def cmd_stability(args: argparse.Namespace) -> int:
    _, _, a = _score(args.first, args.release)
    _, _, b = _score(args.second, args.release)
    result = compare({k: v for k, v in a.items() if v is not None}, {k: v for k, v in b.items() if v is not None})
    print(json.dumps(result, indent=1))
    return 0


def _selection(p: argparse.ArgumentParser) -> None:
    p.add_argument("--split", choices=["dev", "heldout", "spent"], default="dev")
    p.add_argument("--id", action="append", help="only this entry (repeatable)")
    p.add_argument("--release", action="store_true", help="allow the held-out split (release only)")


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="bench", description="corpus and scoring harness for Search")
    sub = parser.add_subparsers(dest="command", required=True)
    p = sub.add_parser("fetch", help="download approved entries from github.com at their pinned commits (logged)")
    _selection(p)
    p.add_argument("--force", action="store_true", help="download again even if unpacked")
    p.set_defaults(func=cmd_fetch)
    p = sub.add_parser("keys", help="fill key locations from each fix commit (functions the fix changed)")
    _selection(p)
    p.add_argument("--force", action="store_true", help="replace locations already filled")
    p.set_defaults(func=cmd_keys)
    p = sub.add_parser("run", help="scan the chosen entries, then score and add a results row")
    _selection(p)
    p.add_argument("--mode", choices=["core", "old"], required=True)
    p.add_argument("--run-id")
    p.add_argument("--jobs", type=int, default=3)
    p.add_argument("--max-cost", type=float, default=2.0, help="cap per scan (USD)")
    p.add_argument("--warm-from", help="copy this run's model cache first (a warm run)")
    p.add_argument("--note", default="", help="what changed, for the results table")
    p.add_argument("--scan-arg", action="append", default=[], help="extra argument for `vibesecure scan` (repeatable)")
    p.add_argument("--no-table", action="store_true")
    p.set_defaults(func=cmd_run)
    p = sub.add_parser("score", help="score a finished run")
    p.add_argument("run")
    p.add_argument("--release", action="store_true")
    p.add_argument("--table", action="store_true", help="also add a results row")
    p.add_argument("--note", default="")
    p.set_defaults(func=cmd_score)
    p = sub.add_parser("decide", help="answer a borderline claim: does it state the rubric's mechanism?")
    p.add_argument("run")
    p.add_argument("item", help="entry/item, as `bench score` prints it")
    p.add_argument("claim", type=int, help="the [n] number `bench score` prints")
    p.add_argument("answer", choices=["yes", "no"])
    p.add_argument("--release", action="store_true")
    p.set_defaults(func=cmd_decide)
    p = sub.add_parser("sample", help="blind, shuffled claim sample for precision labelling")
    p.add_argument("runs", nargs="+")
    p.add_argument("--n", type=int, default=25)
    p.add_argument("--seed", type=int, default=1)
    p.add_argument("--out", required=True, help="folder for sample.csv and sample-key.json")
    p.add_argument("--release", action="store_true")
    p.set_defaults(func=cmd_sample)
    p = sub.add_parser("label", help="precision from a labelled sample")
    p.add_argument("folder")
    p.set_defaults(func=cmd_label)
    p = sub.add_parser("stability", help="compare two runs on the same entries")
    p.add_argument("first")
    p.add_argument("second")
    p.add_argument("--release", action="store_true")
    p.set_defaults(func=cmd_stability)
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except HeldOutError as exc:
        print(f"refused: {exc}", file=sys.stderr)
        return 2
