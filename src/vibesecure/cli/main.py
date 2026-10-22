"""CLI entry point. Every front door wraps this engine; no logic lives only in a front door."""

import argparse
import sys
from collections.abc import Sequence
from pathlib import Path

from vibesecure.cache.content_hash_cache import ContentHashCache, default_cache_dir
from vibesecure.graph.sqlite_store import SqliteGraphStore


def scan(target: Path, out_dir: Path) -> int:
    target = target.resolve()
    out_dir = out_dir.resolve()
    if not target.is_dir():
        print(f"error: {target} is not a directory", file=sys.stderr)
        return 2
    if out_dir == target or target in out_dir.parents:
        print("error: the output directory must be outside the scanned repo", file=sys.stderr)
        return 2
    out_dir.mkdir(parents=True, exist_ok=True)
    store = SqliteGraphStore(out_dir / "graph.db")
    cache = ContentHashCache(out_dir / "cache")
    try:
        print(f"scan {target}: no scanners wired yet (milestone step 2)")
    finally:
        store.close()
        cache.close()
    return 0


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
