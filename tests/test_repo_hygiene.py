"""Guards against committing secrets by accident (the OpenRouter key lives in .env)."""

import subprocess
from pathlib import Path

ROOT = Path(__file__).parent.parent


def _git(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(["git", *args], cwd=ROOT, capture_output=True, text=True, check=False)


def test_root_env_file_is_git_ignored_and_untracked() -> None:
    assert _git("check-ignore", "-q", ".env").returncode == 0, ".env must stay in .gitignore"
    assert _git("ls-files", "--error-unmatch", ".env").returncode != 0, ".env is tracked by git"


def test_no_env_file_has_ever_been_committed_at_the_root() -> None:
    assert _git("log", "--all", "--oneline", "--", ".env").stdout.strip() == ""


def test_internal_notes_are_ignored_and_never_committed() -> None:
    # docs/ and claude.md stay on the developer's disk only (the user, 2026-11-20).
    for path in ("docs/decisions.md", "claude.md"):
        assert _git("check-ignore", "-q", path).returncode == 0, f"{path} must stay in .gitignore"
        assert _git("log", "--all", "--oneline", "--", path).stdout.strip() == "", f"{path} is in git history"


def test_no_tracked_file_mentions_a_real_openrouter_key() -> None:
    # A real OpenRouter key is the sk-or-v1- prefix followed by a long hex string. Mentioning the
    # prefix in documentation is fine; a prefix with a 32+ character hex tail is not.
    pattern = "sk-or-v1-[0-9a-fA-F]{32,}"
    hits = _git("grep", "-nE", pattern, "--", ".").stdout
    assert hits.strip() == "", f"possible API key in a tracked file:\n{hits}"
