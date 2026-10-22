"""CLI entry point. Every front door wraps this engine; no logic lives only in a front door."""

import argparse
import sys
from collections.abc import Sequence
from pathlib import Path

from vibesecure.cache.content_hash_cache import ContentHashCache, default_cache_dir
from vibesecure.graph.sqlite_store import SqliteGraphStore
from vibesecure.l0.binaries import Fetcher, download
from vibesecure.l0.scan import L0Result, run_l0
from vibesecure.l0.types import RAN
from vibesecure.schema.finding import SEVERITY_RANK

EXIT_CLEAN, EXIT_FINDINGS, EXIT_USAGE, EXIT_INCOMPLETE = 0, 1, 2, 3


def print_summary(result: L0Result) -> None:
    print(f"\nVerdict: {result.verdict()}\n")
    print("Tools:")
    for run in result.runs:
        mark = "ok " if run.status in RAN else "!! "
        version = f" {run.version}" if run.version else ""
        detail = f" - {run.detail}" if run.detail else ""
        print(f"  {mark}{run.tool}{version}: {run.status.value}{detail}")
        for warning in run.warnings:
            print(f"       note: {warning}")
    print("\nCoverage by language (files / analysed by code scanner):")
    for lang in result.coverage.languages:
        print(f"  tier {lang.tier}  {lang.language:<12} {lang.files:>4} / {lang.analysed}")
    if result.coverage.vendored_count:
        print(f"  ({result.coverage.vendored_count} vendored/generated files not counted as gaps)")
    gaps = result.coverage.gap_files
    if gaps:
        print(f"\nNot analysed ({len(gaps)} file(s)):")
        for gap in gaps[:25]:
            print(f"  {gap.path}: {gap.gaps[0]}")
        if len(gaps) > 25:
            print(f"  ... and {len(gaps) - 25} more")
    shown = result.project_findings
    print(f"\nFindings in project code ({len(shown)}):")
    for f in shown[:100]:
        tools = ", ".join(sorted({s.tool for s in f.sources}))
        print(f"  [{f.severity.value:<8}] {f.evidence.file}:{f.evidence.start_line}  {f.title}  ({tools})")
    if len(shown) > 100:
        print(f"  ... and {len(shown) - 100} more")
    if result.vendored_findings:
        print(
            f"\n{len(result.vendored_findings)} more finding(s) are inside vendored/dependency "
            "folders (node_modules, .venv, dist, ...); stored with attrs.vendored=true."
        )


def scan(
    target: Path,
    out_dir: Path,
    cache_dir: Path | None = None,
    fetch: Fetcher = download,
    rules_dir: Path | None = None,
) -> int:
    target = target.resolve()
    out_dir = out_dir.resolve()
    if not target.is_dir():
        print(f"error: {target} is not a directory", file=sys.stderr)
        return EXIT_USAGE
    if out_dir == target or target in out_dir.parents:
        print("error: the output directory must be outside the scanned repo", file=sys.stderr)
        return EXIT_USAGE
    out_dir.mkdir(parents=True, exist_ok=True)
    cache_dir = cache_dir or default_cache_dir()
    store = SqliteGraphStore(out_dir / "graph.db")
    cache = ContentHashCache(out_dir / "cache")
    try:
        result = run_l0(target, out_dir / "l0", cache_dir, rules_dir=rules_dir, fetch=fetch)
        for finding in result.findings:
            store.upsert_finding(finding)
    finally:
        store.close()
        cache.close()
    print_summary(result)
    if not result.complete:
        return EXIT_INCOMPLETE
    worst = max((SEVERITY_RANK[f.severity] for f in result.project_findings), default=-1)
    return EXIT_FINDINGS if worst >= 0 else EXIT_CLEAN


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="vibesecure")
    sub = parser.add_subparsers(dest="command", required=True)
    scan_parser = sub.add_parser("scan", help="scan a repository (read-only)")
    scan_parser.add_argument("path", type=Path)
    scan_parser.add_argument("--out", type=Path, default=default_cache_dir() / "scans")
    args = parser.parse_args(argv)
    return scan(args.path, args.out)


if __name__ == "__main__":
    raise SystemExit(main())
