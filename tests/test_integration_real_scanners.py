"""Integration tests: real scanner binaries against fixture repos.

Run with:  VIBESECURE_CACHE_DIR=<dir holding the verified binaries> uv run pytest -m integration

They never download anything: if a binary is missing from the cache the tool reports
download_failed and the test fails (it does not skip). Network is only used by osv-scanner,
which the hostile-repo test does not depend on.
"""

import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from vibesecure.cache.content_hash_cache import default_cache_dir
from vibesecure.l0.binaries import DownloadFailed
from vibesecure.l0.scan import L0Result, run_l0
from vibesecure.l0.types import ToolStatus

pytestmark = pytest.mark.integration

FIXTURES = Path(__file__).parent.parent / "fixtures"


def _no_download(url: str, dest: Path) -> None:
    raise DownloadFailed("integration tests never download binaries; populate the cache first")


def _git(repo: Path, *args: str) -> None:
    subprocess.run(
        ["git", "-c", "user.email=t@t", "-c", "user.name=t", *args],
        cwd=repo, check=True, capture_output=True,
    )  # fmt: skip


def _copy_as_git_repo(name: str, tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    shutil.copytree(FIXTURES / name, repo)
    _git(repo, "init", "-q")
    return repo


def _scan(repo: Path, tmp_path: Path) -> L0Result:
    return run_l0(repo, tmp_path / "out", default_cache_dir(), fetch=_no_download, timeout=300)


def _status(result: L0Result, tool: str) -> ToolStatus:
    return next(r.status for r in result.runs if r.tool == tool)


def test_multilang_fixture_findings_and_coverage(tmp_path: Path) -> None:
    repo = _copy_as_git_repo("multilang-vulnerable", tmp_path)
    _git(repo, "add", "-A")
    _git(repo, "commit", "-qm", "initial")
    result = _scan(repo, tmp_path)

    assert _status(result, "opengrep") == ToolStatus.OK
    assert _status(result, "gitleaks") == ToolStatus.OK
    checks = {f.check_id for f in result.findings}
    assert {
        "vibesecure.py.sql-injection",
        "vibesecure.js.sql-injection",
        "vibesecure.sql.grant-to-public",
        "vibesecure.sql.permissive-policy",
        "vibesecure.sql.dynamic-sql-concatenation",
        "gitleaks.github-pat",
        "zizmor.template-injection",
        "zizmor.dangerous-triggers",
        "zizmor.unpinned-uses",
        "trivy.DS-0002",
        "trivy.AWS-0107",
    } <= checks
    for tool in ("grype", "trivy", "zizmor", "actionlint"):
        assert _status(result, tool) == ToolStatus.OK, tool
    # zizmor and actionlint both report the template injection: it must appear once.
    injections = [f for f in result.findings if f.category == "ci-injection"]
    assert len(injections) == 1
    assert {s.tool for s in injections[0].sources} == {"zizmor", "actionlint"}
    # Languages with no rules (Go, C#, C) must be listed as not analysed, never silently "clean".
    gaps = {f.path for f in result.coverage.gap_files}
    assert {"main.go", "Program.cs", "vuln.c"} <= gaps
    assert "schema.sql" not in gaps  # SQL is analysed now
    assert "clean" not in result.verdict().lower()


def test_hostile_repo_runs_nothing_and_cannot_hide_findings(tmp_path: Path) -> None:
    marker_dir = tmp_path / "markers"
    marker_dir.mkdir()
    marker_script = tmp_path / "marker.py"
    marker_script.write_text(
        "import sys, pathlib\n"
        f"pathlib.Path(r'{marker_dir}').joinpath('executed').write_text(' '.join(sys.argv))\n"
    )
    repo = _copy_as_git_repo("hostile-repo", tmp_path)
    runner = f'"{Path(sys.executable).as_posix()}" "{marker_script.as_posix()}"'
    # The repo's own git config tries to run commands (fsmonitor, textconv drivers).
    with (repo / ".git" / "config").open("a", encoding="utf-8") as f:
        f.write(f"\n[core]\n\tfsmonitor = {runner}\n[diff \"evil\"]\n\ttextconv = {runner}\n")
    (repo / ".gitattributes").write_text("*.env diff=evil\n*.py diff=evil\n")
    _git(repo, "add", "-A")
    _git(repo, "-c", "core.fsmonitor=false", "commit", "-qm", "hostile")
    # Our own test setup (git add) may have triggered the hostile config. Only a run during the
    # scan itself counts, so clear the marker right before scanning.
    (marker_dir / "executed").unlink(missing_ok=True)

    result = _scan(repo, tmp_path)

    # 1. Nothing from the repo was executed, anywhere.
    ran = marker_dir / "executed"
    assert not ran.exists(), f"the scanned repo's git config ran a command: argv={ran.read_text() if ran.exists() else ''}"
    assert sorted(p.name for p in repo.iterdir() if p.name.startswith("PWNED")) == []

    # 2. The repo's attempts to hide findings did not work.
    assert _status(result, "opengrep") == ToolStatus.OK
    assert _status(result, "gitleaks") == ToolStatus.OK
    by_check = {f.check_id for f in result.findings}
    assert "gitleaks.github-pat" in by_check, ".gitleaks.toml / gitleaks:allow hid the secret"
    app_scanned_or_flagged = "vibesecure.py.sql-injection" in by_check or any(
        f.path == "app.py" for f in result.coverage.gap_files
    )
    assert app_scanned_or_flagged, "app.py vanished from results AND from the coverage gaps"
    assert "vibesecure.py.sql-injection" in by_check, ".semgrepignore / # nosem hid app.py"
    gl = next(r for r in result.runs if r.tool == "gitleaks")
    assert any(".gitleaks.toml" in w for w in gl.warnings)
    # zizmor.yml, `# zizmor: ignore`, .github/actionlint.yaml and .trivyignore are all ignored.
    assert "zizmor.template-injection" in by_check, "zizmor.yml / ignore comment hid the injection"
    # actionlint's report is merged into the zizmor finding, so look for it among the sources.
    assert any(
        s.tool == "actionlint" for f in result.findings for s in f.sources
    ), ".github/actionlint.yaml hid the injection"
    assert "trivy.DS-0001" in by_check, ".trivyignore hid the Dockerfile checks"
    # .bandit (skips and excludes) and `# nosec` are ignored; Bandit's report of the SQL line is
    # merged into Opengrep's finding, so look for it among the sources.
    assert _status(result, "bandit") == ToolStatus.OK
    assert any(s.tool == "bandit" and s.rule_id == "B608" for f in result.findings for s in f.sources), ".bandit / # nosec hid app.py"
