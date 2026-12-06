import shutil
import subprocess
import sys
from pathlib import Path

from tests.helpers import evidence
from vibesecure.l0.common import build_finding
from vibesecure.l0.coverage import build_coverage, classify, list_files
from vibesecure.l0.normaliser import normalise
from vibesecure.l0.runner import clean_env, run
from vibesecure.l0.scan import L0Result
from vibesecure.l0.types import ToolRun, ToolStatus
from vibesecure.schema.evidence import Evidence, SyntaxSpan
from vibesecure.schema.finding import FixType, Severity


def _f(tool: str, rule: str, severity: Severity, line: int, category: str | None = "secrets", **attrs):  # type: ignore[no-untyped-def]
    ev = Evidence(
        file="a.py", start_line=line, end_line=line, extraction_method=tool,
        span=SyntaxSpan(node_type="text_range", start_col=1, end_col=5),
    )  # fmt: skip
    return build_finding(
        check_id=f"{tool}.{rule}", tool=tool, rule_id=rule, severity=severity, confidence=0.7,
        title=rule, message=rule, evidence=ev, node_ids=[f"a.py::{rule}"],
        fix_type=FixType.GUIDANCE, category=category, attrs=attrs,
    )  # fmt: skip


def test_two_tools_same_secret_merge_highest_severity_wins_sources_kept() -> None:
    merged = normalise(
        [_f("gitleaks", "github-pat", Severity.HIGH, 3), _f("opengrep", "hardcoded", Severity.MEDIUM, 3)]
    )
    assert len(merged) == 1
    m = merged[0]
    assert m.severity == Severity.HIGH
    assert {(s.tool, s.severity) for s in m.sources} == {
        ("gitleaks", Severity.HIGH),
        ("opengrep", Severity.MEDIUM),
    }


def test_different_lines_or_categories_do_not_merge() -> None:
    assert len(normalise([_f("gitleaks", "a", Severity.HIGH, 3), _f("opengrep", "b", Severity.HIGH, 9)])) == 2
    assert (
        len(normalise([_f("gitleaks", "a", Severity.HIGH, 3), _f("opengrep", "b", Severity.HIGH, 3, category="injection")]))
        == 2
    )
    assert len(normalise([_f("gitleaks", "a", Severity.HIGH, 3, category=None), _f("opengrep", "b", Severity.HIGH, 3, category=None)])) == 2


def test_same_tool_overlap_does_not_merge_two_distinct_findings() -> None:
    assert len(normalise([_f("opengrep", "a", Severity.HIGH, 3), _f("opengrep", "b", Severity.HIGH, 3)])) == 2


def test_same_id_merges_history_and_tree_flags() -> None:
    tree = _f("gitleaks", "x", Severity.HIGH, 3, in_working_tree=True, in_history=False, commit=None)
    hist = _f("gitleaks", "x", Severity.HIGH, 3, in_working_tree=False, in_history=True, commit="abc")
    (m,) = normalise([tree, hist])
    assert m.attrs["in_history"] is True and m.attrs["in_working_tree"] is True
    assert m.attrs["commit"] == "abc"


def test_advisory_alias_overlap_on_same_package_merges() -> None:
    a = _f("osv-scanner", "PYSEC-1", Severity.HIGH, 1, category="vulnerable-dependency",
           package="django", version="2.2.0", advisory_ids=["PYSEC-1"], aliases=["CVE-1"])  # fmt: skip
    b = _f("grype", "GHSA-1", Severity.CRITICAL, 1, category="vulnerable-dependency",
           package="django", version="2.2.0", advisory_ids=["GHSA-1"], aliases=["CVE-1"])  # fmt: skip
    (m,) = normalise([a, b])
    assert m.severity == Severity.CRITICAL and len(m.sources) == 2


def test_scanners_two_levels_apart_mark_the_finding_disputed_and_one_level_apart_do_not() -> None:
    def pair(low: Severity, high: Severity) -> dict:  # type: ignore[type-arg]
        a = _f("osv-scanner", "PYSEC-2", high, 1, category="vulnerable-dependency", package="aiohttp", version="3.13.2", advisory_ids=["PYSEC-2"], aliases=["CVE-2"])
        b = _f("grype", "GHSA-2", low, 1, category="vulnerable-dependency", package="aiohttp", version="3.13.2", advisory_ids=["GHSA-2"], aliases=["CVE-2"])
        (m,) = normalise([a, b])
        return {"severity": m.severity, "disputed": m.attrs.get("disputed")}

    assert pair(Severity.LOW, Severity.CRITICAL) == {"severity": Severity.CRITICAL, "disputed": True}  # the highest still wins
    assert pair(Severity.HIGH, Severity.CRITICAL)["disputed"] is None
    only_one = normalise([_f("osv-scanner", "PYSEC-3", Severity.CRITICAL, 1, category="vulnerable-dependency", package="black", version="1", advisory_ids=["PYSEC-3"])])
    assert only_one[0].attrs.get("disputed") is None  # one scanner cannot dispute itself


def test_output_sorted_by_severity_then_location() -> None:
    out = normalise([_f("t", "low", Severity.LOW, 1, category=None), _f("t", "crit", Severity.CRITICAL, 9, category=None)])
    assert [f.severity for f in out] == [Severity.CRITICAL, Severity.LOW]


def test_classify_files() -> None:
    assert classify("src/app.py") == ("code", "python")
    assert classify("a/B.TSX") == ("code", "typescript")
    assert classify("Program.cs") == ("code", "csharp")
    assert classify("requirements-dev.txt") == ("manifest", None)
    assert classify("pkg/package-lock.json") == ("manifest", None)
    assert classify("README.md") == ("other", None)


def test_list_files_skips_git_and_symlinks(tmp_path: Path) -> None:
    (tmp_path / "a.py").write_text("x")
    (tmp_path / "sub").mkdir()
    (tmp_path / "sub" / "b.go").write_text("x")
    (tmp_path / ".git").mkdir()
    (tmp_path / ".git" / "config").write_text("x")
    assert list_files(tmp_path) == ["a.py", "sub/b.go"]


def _runs(opengrep_files: list[str], status: ToolStatus = ToolStatus.OK) -> list[ToolRun]:
    return [
        ToolRun(tool="opengrep", status=status, scanned_files=opengrep_files),
        ToolRun(tool="gitleaks", status=ToolStatus.OK),
        ToolRun(tool="osv-scanner", status=ToolStatus.OK, scanned_files=["requirements.txt"]),
    ]


def test_coverage_lists_unanalysed_code_files_instead_of_staying_silent() -> None:
    files = ["app.py", "main.go", "vuln.c", "requirements.txt", "go.mod", "README.md"]
    report = build_coverage(files, _runs(["app.py"]))
    gaps = {f.path for f in report.gap_files}
    assert gaps == {"main.go", "vuln.c", "go.mod"}
    langs = {entry.language: entry for entry in report.languages}
    assert langs["python"].tier == 1 and langs["python"].analysed == 1
    assert langs["go"].tier == 2 and langs["go"].analysed == 0


def test_coverage_marks_everything_when_a_tool_did_not_run() -> None:
    runs = [
        ToolRun(tool="opengrep", status=ToolStatus.DOWNLOAD_FAILED),
        ToolRun(tool="gitleaks", status=ToolStatus.OK),
        ToolRun(tool="osv-scanner", status=ToolStatus.FAILED),
    ]
    report = build_coverage(["app.py", "requirements.txt"], runs)
    assert {f.path for f in report.gap_files} == {"app.py", "requirements.txt"}


def test_verdict_never_says_clean_and_flags_incomplete_scans() -> None:
    complete = _runs(["app.py"])
    cov = build_coverage(["app.py", "main.go"], complete)
    assert L0Result(findings=[], runs=complete, coverage=cov).verdict().startswith("NO FINDINGS in what")
    broken = _runs([], ToolStatus.TIMED_OUT)
    result = L0Result(findings=[], runs=broken, coverage=build_coverage([], broken))
    assert result.verdict().startswith("INCOMPLETE") and not result.complete
    assert "clean" not in result.verdict().lower()


def test_runner_times_out_and_reports_it(tmp_path: Path) -> None:
    result = run([sys.executable, "-c", "import time; time.sleep(30)"], tmp_path, timeout=1)
    assert result.timed_out and result.returncode is None


def test_runner_captures_output_and_exit_code(tmp_path: Path) -> None:
    result = run([sys.executable, "-c", "import sys; print('hi'); sys.exit(3)"], tmp_path, timeout=30)
    assert result.returncode == 3 and result.stdout.strip() == "hi" and not result.timed_out


def test_runner_environment_drops_secrets(tmp_path: Path, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    monkeypatch.setenv("OPENROUTER_API_KEY", "super-secret")
    monkeypatch.setenv("GITHUB_TOKEN", "super-secret")
    env = clean_env()
    assert "OPENROUTER_API_KEY" not in env and "GITHUB_TOKEN" not in env
    out = run([sys.executable, "-c", "import os; print(sorted(os.environ))"], tmp_path, timeout=30)
    assert "super-secret" not in out.stdout and "OPENROUTER_API_KEY" not in out.stdout


def test_evidence_helper_still_valid() -> None:
    assert evidence().file


def test_classify_ci_iac_and_vendored() -> None:
    assert classify(".github/workflows/ci.yml") == ("ci", None)
    assert classify("tools/action.yml") == ("ci", None)
    assert classify("Dockerfile") == ("iac", None)
    assert classify("deploy/api.Dockerfile") == ("iac", None)
    assert classify("infra/main.tf") == ("iac", None)
    assert classify("docker-compose.yml") == ("iac", None)
    assert classify("frontend/node_modules/x/index.js") == ("vendored", None)
    assert classify(".venv/Lib/site-packages/a.py") == ("vendored", None)


def test_coverage_ci_iac_and_vendored_gaps() -> None:
    files = [".github/workflows/ci.yml", "Dockerfile", "infra/main.tf", "node_modules/a/b.js"]
    runs = [
        ToolRun(tool="gitleaks", status=ToolStatus.OK),
        ToolRun(tool="zizmor", status=ToolStatus.OK, scanned_files=[".github/workflows/ci.yml"]),
        ToolRun(tool="actionlint", status=ToolStatus.OK, scanned_files=[".github/workflows/ci.yml"]),
        ToolRun(tool="trivy", status=ToolStatus.OK, scanned_files=["Dockerfile"]),
    ]
    report = build_coverage(files, runs)
    by_path = {f.path: f for f in report.files}
    assert by_path[".github/workflows/ci.yml"].examined_by == ["gitleaks", "zizmor", "actionlint"]
    assert {f.path for f in report.gap_files} == {"infra/main.tf"}
    assert report.vendored_count == 1


def test_coverage_ci_gap_when_no_actions_scanner_ran() -> None:
    runs = [ToolRun(tool="zizmor", status=ToolStatus.FAILED), ToolRun(tool="actionlint", status=ToolStatus.FAILED)]
    report = build_coverage([".github/workflows/ci.yml"], runs)
    assert report.gap_files[0].gaps == ["no GitHub Actions scanner ran"]


_PRIORITY = (
    "import os, subprocess, sys\n"
    "if sys.platform == 'win32':\n"
    "    import ctypes\n"
    "    k = ctypes.windll.kernel32\n"
    "    k.GetCurrentProcess.restype = ctypes.c_void_p\n"
    "    k.GetPriorityClass.argtypes = [ctypes.c_void_p]\n"
    "    v = k.GetPriorityClass(k.GetCurrentProcess())\n"
    "    print('low' if v == 0x4000 else 'normal', hex(v))\n"
    "else:\n"
    "    print(os.getpriority(os.PRIO_PROCESS, 0))\n"  # the niceness itself: the tests may start at any, not only 0
)


def _priority(tmp_path: Path) -> tuple[str, str]:
    """The child's priority ('low'/'normal' on Windows, its niceness elsewhere) and the details, for the failure message."""
    res = run([sys.executable, "-c", _PRIORITY], tmp_path, timeout=30)
    detail = f"stdout={res.stdout.strip()!r} stderr={res.stderr.strip()[:300]!r} rc={res.returncode} platform={sys.platform}"
    return (res.stdout.split() or [""])[0], detail


def _niceness_applies() -> tuple[bool, str]:
    """Whether `nice` changes anything on this machine; if not, the effect cannot be seen and the command is checked.
    (The macOS CI runner starts the tests at niceness -10, so `nice -n 10` gives 0 there: that still counts.)"""
    if sys.platform == "win32":
        return True, "windows priority classes"
    nice = shutil.which("nice")
    if nice is None:
        return False, "no nice on PATH"
    probe = ["/bin/sh", "-c", "ps -o nice= -p $$"]
    plain = subprocess.run(probe, capture_output=True, text=True, check=False).stdout.strip()
    lowered = subprocess.run([nice, "-n", "10", *probe], capture_output=True, text=True, check=False).stdout.strip()
    try:
        return int(lowered) > int(plain), f"sh reads {plain!r}, under nice -n 10 {lowered!r}"
    except ValueError:
        return False, f"could not read niceness: {plain!r} / {lowered!r}"


def test_background_scanners_start_at_a_lower_priority_and_others_do_not(tmp_path: Path, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    """Scanners that run beside the map must not take the processor from it; anything else runs as before."""
    from vibesecure.l0 import runner as l0_runner
    from vibesecure.l0.runner import low_priority

    applies, why = _niceness_applies()
    if applies:
        # The real effect. A child inherits its parent's priority, and a CI runner may start the tests at any one (the
        # macOS runner at niceness -10, a Windows one below normal): what must hold is that the block lowers it by our
        # step and that leaving the block puts back whatever it was before.
        before, _ = _priority(tmp_path)
        with low_priority():
            inside, detail = _priority(tmp_path)
        after, _ = _priority(tmp_path)
        if sys.platform == "win32":
            assert inside == "low", f"{detail} ({why})"
        else:
            assert int(inside) == min(19, int(before) + 10), f"started at niceness {before}; {detail} ({why})"
        assert after == before
        return
    # `nice` changes nothing on this machine, so the effect cannot be seen here: check that the scanner is started
    # through `nice -n 10` inside the block and directly outside it.
    started: list[list[str]] = []
    real = subprocess.run

    def spy(argv, *a, **kw):  # type: ignore[no-untyped-def]
        started.append(list(argv))
        return real(argv, *a, **kw)

    monkeypatch.setattr(l0_runner.subprocess, "run", spy)
    run([sys.executable, "-c", "pass"], tmp_path, timeout=30)
    with low_priority():
        run([sys.executable, "-c", "pass"], tmp_path, timeout=30)
    run([sys.executable, "-c", "pass"], tmp_path, timeout=30)
    nice = shutil.which("nice")
    assert nice is not None, f"no way to lower priority on this machine ({why})"
    assert started == [[sys.executable, "-c", "pass"], [nice, "-n", "10", sys.executable, "-c", "pass"],
                       [sys.executable, "-c", "pass"]], f"niceness is not applied here ({why}), so the command was checked"  # fmt: skip


def test_grype_is_gone_and_osv_scanner_reads_the_dependencies() -> None:
    from vibesecure.l0 import scan

    assert "grype" not in scan._ORDER and "osv-scanner" in scan.TOOLS  # dropped 2026-11-14: its findings repeated OSV-Scanner's
