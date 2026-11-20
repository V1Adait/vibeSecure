"""Out-of-date runs (decided 2026-11-20): the file hashes decide, the diff against the recorded commit only explains, and
a hostile repository's git config cannot make git run anything."""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

from vibesecure.cache import snapshot

HAS_GIT = shutil.which("git") is not None


def _repo(tmp_path: Path) -> Path:
    repo = tmp_path / "app"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "app.py").write_text("def handler():\n    return 1\n", encoding="utf-8")
    (repo / "README.md").write_text("hello\n", encoding="utf-8")
    return repo


def _git(repo: Path, *args: str) -> None:
    subprocess.run(["git", "-C", str(repo), "-c", "user.name=t", "-c", "user.email=t@example.com", *args],
                   check=True, capture_output=True)  # fmt: skip


def test_an_unchanged_repository_is_current(tmp_path: Path) -> None:
    repo = _repo(tmp_path)
    out = tmp_path / "out"
    out.mkdir()
    snap = snapshot.record(out, repo)
    assert snap is not None and set(snap.files) == {"README.md", "src/app.py"}
    assert snapshot.load(out) == snap
    assert snapshot.status(snapshot.load(out))["current"] is True


def test_any_change_makes_the_run_out_of_date_and_names_the_files(tmp_path: Path) -> None:
    repo = _repo(tmp_path)
    snap = snapshot.take(repo)
    (repo / "src" / "app.py").write_text("def handler():\n    return 2\n", encoding="utf-8")
    (repo / "new.py").write_text("x = 1\n", encoding="utf-8")
    (repo / "README.md").unlink()
    st = snapshot.status(snap)
    assert st["current"] is False
    assert st["changes"] == {"added": ["new.py"], "removed": ["README.md"], "modified": ["src/app.py"]}


def test_no_snapshot_or_a_missing_folder_is_never_current(tmp_path: Path) -> None:
    assert snapshot.status(None)["current"] is False
    repo = _repo(tmp_path)
    snap = snapshot.take(repo)
    shutil.rmtree(repo)
    assert snapshot.status(snap)["current"] is False
    assert snapshot.diff(snap) == []


def test_without_git_the_changes_are_listed_with_no_diff(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("GIT_CEILING_DIRECTORIES", str(tmp_path))  # a repository above tmp_path is not found
    repo = _repo(tmp_path)
    snap = snapshot.take(repo)
    assert snap.commit is None
    (repo / "src" / "app.py").write_text("changed\n", encoding="utf-8")
    [entry] = snapshot.diff(snap)
    assert entry["file"] == "src/app.py" and entry["diff"] is None and "no git commit" in str(entry["note"])


@pytest.mark.skipif(not HAS_GIT, reason="git is not installed")
def test_the_diff_is_against_the_recorded_commit(tmp_path: Path) -> None:
    repo = _repo(tmp_path)
    _git(repo, "init", "-q")
    _git(repo, "add", ".")
    _git(repo, "commit", "-qm", "first")
    snap = snapshot.take(repo)
    assert snap.commit is not None and len(snap.commit) == 40 and snap.git_prefix == ""
    (repo / "src" / "app.py").write_text("def handler():\n    return 2\n", encoding="utf-8")
    [entry] = snapshot.diff(snap)
    assert entry["file"] == "src/app.py"
    assert "-    return 1" in str(entry["diff"]) and "+    return 2" in str(entry["diff"])


@pytest.mark.skipif(not HAS_GIT, reason="git is not installed")
def test_a_subfolder_of_a_repository_reads_its_blobs_under_the_right_prefix(tmp_path: Path) -> None:
    top = tmp_path / "mono"
    top.mkdir()
    repo = _repo(top)  # mono/app
    _git(top, "init", "-q")
    _git(top, "add", ".")
    _git(top, "commit", "-qm", "first")
    snap = snapshot.take(repo)
    assert snap.git_prefix == "app/"
    (repo / "README.md").write_text("bye\n", encoding="utf-8")
    [entry] = snapshot.diff(snap)
    assert "-hello" in str(entry["diff"]) and "+bye" in str(entry["diff"])


@pytest.mark.skipif(not HAS_GIT, reason="git is not installed")
def test_a_hostile_git_config_runs_nothing(tmp_path: Path) -> None:
    """fsmonitor, a pager, an external diff, a textconv driver and a clean filter, each set to write a marker file. The
    snapshot and the diff must leave no marker."""
    repo = _repo(tmp_path)
    _git(repo, "init", "-q")
    marker = tmp_path / "pwned"
    cmd = f"sh -c 'echo x > {marker.as_posix()}'"
    (repo / ".gitattributes").write_text("*.py diff=evil filter=evil\n", encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-qm", "first")
    for key in ("core.fsmonitor", "core.pager", "diff.external", "diff.evil.textconv", "filter.evil.clean",
                "filter.evil.smudge"):  # fmt: skip
        _git(repo, "config", key, cmd)
    snap = snapshot.take(repo)
    (repo / "src" / "app.py").write_text("changed\n", encoding="utf-8")
    snapshot.status(snap)
    snapshot.diff(snap)
    assert not marker.exists()


def test_only_files_the_hashes_name_are_diffed(tmp_path: Path) -> None:
    repo = _repo(tmp_path)
    snap = snapshot.take(repo)
    (repo / "src" / "app.py").write_text("changed\n", encoding="utf-8")
    assert snapshot.diff(snap, only=["../../etc/passwd"]) == []
    assert [e["file"] for e in snapshot.diff(snap, only=["src/app.py"])] == ["src/app.py"]
