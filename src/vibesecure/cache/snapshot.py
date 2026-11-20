"""What a run looked at: one hash over the repository's files, a hash per file, and the git commit when there is one.

Decided 2026-11-20 (the user: "B but with git diff too"). Every Scan, Red team, Evaluate and Ship run saves a snapshot;
a run is out of date as soon as any file's hash differs from the repository now, and Ship then counts it as "not
checked". The hashes decide; git only explains, by showing what changed since the recorded commit.

The repository is hostile, and its git config can make git run commands (core.fsmonitor, diff drivers, textconv, filters,
a pager). So git is asked only two read-only plumbing questions that run none of those (`rev-parse`, `cat-file`), with the
dangerous settings switched off by `-c` anyway, and the diff itself is made here with stdlib difflib from the old blob and
the file on disk. If git is missing, fails or the folder is not a repository, only the list of changed files is shown.
"""

from __future__ import annotations

import difflib
import hashlib
import json
import os
import subprocess
from pathlib import Path

from pydantic import BaseModel, ConfigDict

from vibesecure.cache.content_hash_cache import hash_file
from vibesecure.l0.coverage import list_files

FILE = "snapshot.json"
GIT_TIMEOUT = 10.0
DIFF_MAX_BYTES = 512 * 1024  # a larger file is listed as changed, not diffed
DIFF_MAX_FILES = 50
DIFF_MAX_LINES = 400  # per file


class Snapshot(BaseModel):
    """The repository as a run saw it. `files` maps each repo-relative path to its sha256; `tree` is a hash over them."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    root: str  # the folder that was hashed, so the app can compare it later
    tree: str
    files: dict[str, str]
    commit: str | None = None  # HEAD when the run started, if the folder is in a git repository
    git_prefix: str = ""  # the folder's path inside that repository ("" at its top), for reading old blobs


class Changes(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    added: list[str] = []
    removed: list[str] = []
    modified: list[str] = []

    @property
    def any(self) -> bool:
        return bool(self.added or self.removed or self.modified)


def _tree_hash(files: dict[str, str]) -> str:
    return hashlib.sha256(json.dumps(sorted(files.items()), separators=(",", ":")).encode()).hexdigest()


def _hashes(repo: Path) -> dict[str, str]:
    out: dict[str, str] = {}
    for rel in list_files(repo):  # the files the scan reads: every regular file, no symlinks, no .git
        try:
            out[rel] = hash_file(repo / rel)
        except OSError:
            out[rel] = "unreadable"  # still listed, so a file that becomes readable shows as changed
    return out


def git_read(repo: Path, *args: str, binary: bool = False) -> bytes | None:
    """One read-only git question about `repo`, or None if git is missing or says no. Never a command from the repo's
    config: no pager, no fsmonitor, no hooks, no external diff or textconv, and no index lock taken."""
    env = {**os.environ, "GIT_PAGER": "cat", "PAGER": "cat", "GIT_TERMINAL_PROMPT": "0", "GIT_OPTIONAL_LOCKS": "0"}
    safe = ["-c", "core.fsmonitor=false", "-c", f"core.hooksPath={os.devnull}", "-c", "core.pager=cat",
            "-c", "diff.external=", "-c", "core.untrackedCache=false"]  # fmt: skip
    try:
        done = subprocess.run(["git", "--no-pager", *safe, "-C", str(repo), *args], capture_output=True, env=env,
                              timeout=GIT_TIMEOUT, check=False, stdin=subprocess.DEVNULL)  # fmt: skip
    except (OSError, subprocess.SubprocessError):
        return None
    return done.stdout if done.returncode == 0 else None


def _commit(repo: Path) -> tuple[str | None, str]:
    head = git_read(repo, "rev-parse", "--verify", "--quiet", "HEAD^{commit}")
    prefix = git_read(repo, "rev-parse", "--show-prefix")
    if head is None or prefix is None:
        return None, ""
    sha = head.decode("ascii", "replace").strip()
    if len(sha) not in (40, 64) or any(c not in "0123456789abcdef" for c in sha):
        return None, ""
    return sha, prefix.decode("utf-8", "replace").strip()


def take(repo: Path) -> Snapshot:
    files = _hashes(repo)
    commit, prefix = _commit(repo)
    return Snapshot(root=str(repo.resolve()), tree=_tree_hash(files), files=files, commit=commit, git_prefix=prefix)


def save(folder: Path, snap: Snapshot) -> Path:
    path = folder / FILE
    path.write_text(snap.model_dump_json(), encoding="utf-8")
    return path


def record(folder: Path, repo: Path) -> Snapshot | None:
    """Take and save a snapshot for a run; a failure never stops the run (it is then simply out of date)."""
    try:
        snap = take(repo)
        save(folder, snap)
        return snap
    except OSError:
        return None


def load(folder: Path) -> Snapshot | None:
    try:
        return Snapshot.model_validate_json((folder / FILE).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def changes(snap: Snapshot, now: dict[str, str]) -> Changes:
    return Changes(
        added=sorted(now.keys() - snap.files.keys()),
        removed=sorted(snap.files.keys() - now.keys()),
        modified=sorted(p for p in snap.files.keys() & now.keys() if snap.files[p] != now[p]),
    )


def status(snap: Snapshot | None) -> dict[str, object]:
    """Whether a run is current against its repository now. No snapshot (a run from before this was recorded) or a
    folder that is gone is out of date: it errs toward "not checked", never toward a false "go"."""
    if snap is None:
        return {"current": False, "reason": "this run recorded no snapshot", "changes": Changes().model_dump()}
    repo = Path(snap.root)
    if not repo.is_dir():
        return {"current": False, "reason": f"the project folder is gone: {snap.root}", "commit": snap.commit,
                "changes": Changes().model_dump()}  # fmt: skip
    now = _hashes(repo)
    if _tree_hash(now) == snap.tree:
        return {"current": True, "commit": snap.commit, "changes": Changes().model_dump()}
    return {"current": False, "reason": "files changed since this run", "commit": snap.commit,
            "changes": changes(snap, now).model_dump()}  # fmt: skip


def _text(data: bytes) -> list[str] | None:
    if b"\0" in data[:8192] or len(data) > DIFF_MAX_BYTES:
        return None
    return data.decode("utf-8", "replace").splitlines(keepends=True)


def diff(snap: Snapshot, only: list[str] | None = None) -> list[dict[str, object]]:
    """A unified diff per changed file, between the recorded commit and the file on disk now. Without a commit, or for
    a binary or very large file, the entry says so and has no diff. Git's output is data; nothing in it is followed.
    Only files the hashes say changed are read (`only` narrows them), so no path from a request reaches the disk."""
    repo = Path(snap.root)
    if not repo.is_dir():
        return []
    c = changes(snap, _hashes(repo))
    files = [*c.modified, *c.added, *c.removed]
    if only is not None:
        files = [f for f in files if f in set(only)]
    out: list[dict[str, object]] = []
    for rel in files[:DIFF_MAX_FILES]:
        entry: dict[str, object] = {"file": rel, "diff": None}
        old: bytes | None = None
        if snap.commit:
            # a missing blob (a file added since the commit) reads as empty
            old = git_read(repo, "cat-file", "blob", f"{snap.commit}:{snap.git_prefix}{rel}") or b""
        try:
            new = (repo / rel).read_bytes() if (repo / rel).is_file() and not (repo / rel).is_symlink() else b""
        except OSError:
            new = b""
        if old is None:
            entry["note"] = "no git commit was recorded for this run"
        else:
            a, b = _text(old), _text(new)
            if a is None or b is None:
                entry["note"] = "binary or too large to show"
            else:
                lines = list(difflib.unified_diff(a, b, f"{(snap.commit or '')[:12]}:{rel}", f"now:{rel}"))
                entry["diff"] = "".join(lines[:DIFF_MAX_LINES])
                entry["truncated"] = len(lines) > DIFF_MAX_LINES
        out.append(entry)
    return out
