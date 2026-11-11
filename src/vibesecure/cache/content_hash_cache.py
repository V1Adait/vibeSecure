"""Per-file content-hash cache for extraction results.

Keyed by (sha256 of file bytes, extractor name, extractor version). Writes only inside the
cache directory it is given, never inside the scanned repo.
"""

import hashlib
import os
import sqlite3
import threading
from pathlib import Path


def default_cache_dir() -> Path:
    override = os.environ.get("VIBESECURE_CACHE_DIR")
    if override:
        return Path(override)
    base = os.environ.get("LOCALAPPDATA") or os.environ.get("XDG_CACHE_HOME")
    return (Path(base) if base else Path.home() / ".cache") / "vibesecure"


def hash_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def hash_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


class ContentHashCache:
    def __init__(self, cache_dir: Path) -> None:
        cache_dir.mkdir(parents=True, exist_ok=True)
        # One connection shared by worker threads (parallel model calls), guarded by a lock.
        self._db = sqlite3.connect(str(cache_dir / "extraction-cache.db"), check_same_thread=False)
        self._lock = threading.Lock()
        # Every put commits, and by default each commit waits for the disk (one sync per file analysed: minutes on a
        # first scan of a large repo, most of all on Windows). A write-ahead log with relaxed syncing commits without
        # waiting and still cannot corrupt the file; a power cut can only lose the newest entries, which is fine for a
        # cache.
        self._db.execute("PRAGMA journal_mode=WAL")
        self._db.execute("PRAGMA synchronous=NORMAL")
        self._db.execute(
            "CREATE TABLE IF NOT EXISTS entries (content_hash TEXT NOT NULL, extractor TEXT NOT NULL,"
            " version TEXT NOT NULL, payload TEXT NOT NULL,"
            " PRIMARY KEY (content_hash, extractor, version))"
        )

    def get(self, content_hash: str, extractor: str, version: str) -> str | None:
        with self._lock:
            row = self._db.execute(
                "SELECT payload FROM entries WHERE content_hash = ? AND extractor = ? AND version = ?",
                (content_hash, extractor, version),
            ).fetchone()
        return None if row is None else str(row[0])

    def put(self, content_hash: str, extractor: str, version: str, payload: str) -> None:
        with self._lock:
            self._db.execute(
                "INSERT OR REPLACE INTO entries (content_hash, extractor, version, payload)"
                " VALUES (?, ?, ?, ?)",
                (content_hash, extractor, version, payload),
            )
            self._db.commit()

    def put_many(self, rows: list[tuple[str, str, str, str]]) -> None:
        """Many (content_hash, extractor, version, payload) entries in one transaction."""
        if not rows:
            return
        with self._lock:
            self._db.executemany(
                "INSERT OR REPLACE INTO entries (content_hash, extractor, version, payload) VALUES (?, ?, ?, ?)", rows
            )
            self._db.commit()

    def close(self) -> None:
        self._db.close()
