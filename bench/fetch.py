"""`bench fetch`: download the corpus archives from github.com at pinned commits.

The only network access in the harness (decided 2026-10-31). Scans and tests never fetch.
- Only `github.com` and its archive host `codeload.github.com`, over https; a redirect anywhere
  else is refused.
- The first fetch of an archive records its SHA-256 in `bench/pins.yaml`; later fetches must
  match it, and a mismatch is a hard failure.
- Every attempt is logged in `bench/fetch.log`.
- Archives are unpacked with the `data` filter: no links, no absolute paths, nothing outside the
  target folder. Nothing in them is ever run.
"""

import hashlib
import io
import shutil
import tarfile
import time
import urllib.request
from collections.abc import Callable
from pathlib import Path
from urllib.parse import urlparse

from bench.corpus import FETCH_LOG, Entry, load_pins, save_pins, source_dir, work_dir

ALLOWED_HOSTS = {"github.com", "codeload.github.com"}
MAX_BYTES = 400 * 1024 * 1024
TIMEOUT = 120

Opener = Callable[[str], bytes]


class FetchError(Exception):
    pass


def archive_url(repo: str, commit: str) -> str:
    return f"https://github.com/{repo}/archive/{commit}.tar.gz"


def _check_url(url: str) -> None:
    u = urlparse(url)
    if u.scheme != "https" or u.hostname not in ALLOWED_HOSTS:
        raise FetchError(f"refused: only https://github.com is allowed, got {url}")


class _GitHubOnly(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[no-untyped-def]
        _check_url(newurl)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def github_opener(url: str) -> bytes:
    _check_url(url)
    opener = urllib.request.build_opener(_GitHubOnly)
    with opener.open(urllib.request.Request(url, headers={"User-Agent": "vibesecure-bench"}), timeout=TIMEOUT) as resp:
        data = resp.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES:
        raise FetchError(f"archive larger than {MAX_BYTES} bytes: {url}")
    return data


def _log(log: Path, line: str) -> None:
    with log.open("a", encoding="utf-8") as f:
        f.write(f"{time.strftime('%Y-%m-%dT%H:%M:%S')} {line}\n")


def unpack(data: bytes, dest: Path) -> None:
    """Unpack a GitHub archive into dest, dropping its single top folder."""
    tmp = dest.with_name(dest.name + ".partial")
    if tmp.exists():
        shutil.rmtree(tmp)
    tmp.mkdir(parents=True)
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as tar:
        tar.extractall(tmp, filter="data")
    tops = list(tmp.iterdir())
    root = tops[0] if len(tops) == 1 and tops[0].is_dir() else tmp
    if dest.exists():
        shutil.rmtree(dest)
    if root is tmp:
        tmp.rename(dest)
    else:
        root.rename(dest)
        shutil.rmtree(tmp)


def fetch_commit(repo: str, commit: str, *, opener: Opener = github_opener, root: Path | None = None,
                 pins_file: Path | None = None, log: Path = FETCH_LOG, force: bool = False) -> Path:
    dest = source_dir(repo, commit, root)
    if dest.exists() and not force:
        return dest
    key = f"{repo}@{commit}"
    pins = load_pins(pins_file) if pins_file else load_pins()
    url = archive_url(repo, commit)
    try:
        data = opener(url)
    except Exception as exc:
        _log(log, f"FAIL {url} {type(exc).__name__}: {exc}")
        raise FetchError(f"{url}: {exc}") from exc
    digest = hashlib.sha256(data).hexdigest()
    pinned = pins.get(key)
    if pinned is not None and pinned != digest:
        _log(log, f"HASH MISMATCH {url} got {digest} pinned {pinned}")
        raise FetchError(f"checksum mismatch for {key}: got {digest}, pinned {pinned}")
    unpack(data, dest)
    if pinned is None:
        pins[key] = digest
        save_pins(pins, pins_file) if pins_file else save_pins(pins)
    _log(log, f"OK {url} {len(data)} bytes sha256 {digest}{' (new pin)' if pinned is None else ''}")
    return dest


def fetch_entry(entry: Entry, **kw: object) -> list[Path]:
    commits = [entry.pre_fix_commit] + ([entry.fix_commit] if entry.fix_commit else [])
    return [fetch_commit(entry.repo, c, **kw) for c in commits]  # type: ignore[arg-type]


def fetched(entry: Entry, root: Path | None = None) -> bool:
    return source_dir(entry.repo, entry.pre_fix_commit, root or work_dir()).is_dir()
