"""Bandit: the real tool on the fixtures (it is a Python dependency, so nothing is downloaded)."""

import shutil
from pathlib import Path

from vibesecure.l0.bandit import parse_bandit, run_bandit
from vibesecure.l0.coverage import build_coverage, classify, list_files
from vibesecure.l0.normaliser import normalise
from vibesecure.l0.types import ToolStatus
from vibesecure.schema.finding import Severity

FIXTURES = Path(__file__).parent.parent / "fixtures"


def python_files(repo: Path) -> list[str]:
    return [f for f in list_files(repo) if classify(f) == ("code", "python")]


def scan(repo: Path, work: Path) -> tuple[ToolStatus, list[str], dict[str, tuple[str, int, list[str], str]]]:
    run, found = run_bandit("test", repo, python_files(repo), work)
    data = {f.check_id: (f.evidence.file, f.evidence.start_line, f.node_ids, (repo / f.evidence.file).read_bytes()[f.evidence.span.start_byte : f.evidence.span.end_byte].decode()) for f in found if f.evidence.span and f.evidence.span.start_byte is not None}  # fmt: skip
    return run.status, run.scanned_files, data


def test_finds_the_python_problems_with_exact_spans_and_function_ids(tmp_path: Path) -> None:
    status, scanned, found = scan(FIXTURES / "multilang-vulnerable", tmp_path / "w")
    assert status == ToolStatus.OK and scanned == ["app.py"]
    assert found["bandit.B605"] == ("app.py", 19, ["app.py::ping", "#1"], 'os.system("ping " + host)')
    assert found["bandit.B301"][2:] == (["app.py::load", "#1"], "pickle.loads(request.data)")
    assert found["bandit.B102"][2:] == (["app.py::run_generated", "#1"], "exec(resp.choices[0].message.content)")  # model output run as code
    assert found["bandit.B608"][2] == ["app.py::user", "#1"] and found["bandit.B403"][2] == ["app.py::<module>", "#1"]


def test_a_hostile_repo_cannot_switch_bandit_off(tmp_path: Path) -> None:
    repo = FIXTURES / "hostile-repo"
    assert "skips" in (repo / ".bandit").read_text() and "# nosec" in (repo / "app.py").read_text()
    status, scanned, found = scan(repo, tmp_path / "w")
    assert status == ToolStatus.OK and "app.py" in scanned  # the .bandit exclude list was ignored
    assert found["bandit.B608"][:2] == ("app.py", 6)  # and so were its skips and the `# nosec` on that line


def test_bandit_never_imports_or_runs_the_repo(tmp_path: Path) -> None:
    repo, marker = tmp_path / "repo", tmp_path / "ran"
    (repo / "bandit").mkdir(parents=True)
    payload = f"import pathlib; pathlib.Path(r'{marker}').write_text('ran')\n"
    for name in ("sitecustomize.py", "usercustomize.py", "bandit/__init__.py", "bandit/__main__.py", "app.py"):
        (repo / name).write_text(payload)
    status, _, _ = scan(repo, tmp_path / "w")
    assert status == ToolStatus.OK and not marker.exists()


def test_the_finding_id_does_not_move_when_lines_are_added_above(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    shutil.copytree(FIXTURES / "multilang-vulnerable", repo)
    run, before = run_bandit("test", repo, python_files(repo), tmp_path / "w1")
    app = repo / "app.py"
    app.write_text("# a comment\n\nimport sys\n\n\ndef unrelated():\n    return sys.argv\n\n" + app.read_text())
    run, after = run_bandit("test", repo, python_files(repo), tmp_path / "w2")
    assert {f.check_id: f.id for f in before} == {f.check_id: f.id for f in after}
    assert {f.evidence.start_line for f in after} != {f.evidence.start_line for f in before}


def test_vendored_directories_are_not_scanned_and_no_python_means_nothing_to_scan(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    (repo / "node_modules" / "pkg").mkdir(parents=True)
    (repo / ".venv" / "lib").mkdir(parents=True)
    bad = "import os\nos.system('x' + input())\n"
    for p in ("node_modules/pkg/a.py", ".venv/lib/b.py", "main.py"):
        (repo / p).write_text(bad)
    status, scanned, _ = scan(repo, tmp_path / "w")
    assert status == ToolStatus.OK and scanned == ["main.py"]
    empty = tmp_path / "empty"
    empty.mkdir()
    (empty / "index.js").write_text("eval(x)\n")
    assert run_bandit("test", empty, python_files(empty), tmp_path / "w3")[0].status == ToolStatus.NOTHING_TO_SCAN


def test_asserts_and_plain_random_numbers_are_not_reported(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "test_x.py").write_text("def test_a(x):\n    assert x\n")
    (repo / "dice.py").write_text("import random\n\n\ndef roll():\n    return random.randint(1, 6)\n")
    _, scanned, found = scan(repo, tmp_path / "w")
    assert scanned == ["dice.py", "test_x.py"] and found == {}  # B101 and B311 are skipped (D16)


def test_parser_reports_unparsable_files_and_maps_severity_and_cwe(tmp_path: Path) -> None:
    root = tmp_path / "repo"
    root.mkdir()
    (root / "a.py").write_text("x = 1\npassword = 'hunter2'\n")
    raw = {
        "metrics": {"_totals": {}, str(root / "a.py"): {}, str(root / "broken.py"): {}},
        "errors": [{"filename": str(root / "broken.py"), "reason": "syntax error while parsing AST from file"}],
        "results": [{"filename": str(root / "a.py"), "test_id": "B105", "test_name": "hardcoded_password_string", "issue_severity": "LOW",
                     "issue_confidence": "MEDIUM", "issue_text": "Possible hardcoded password: 'hunter2'", "issue_cwe": {"id": 259},
                     "line_number": 2, "line_range": [2], "col_offset": 11, "end_col_offset": 20, "more_info": "u"}],
    }  # fmt: skip
    parsed = parse_bandit(raw, root)
    assert parsed.scanned_files == ["a.py", "broken.py"] and parsed.warnings == ["syntax error while parsing AST from file: broken.py"]
    (f,) = parsed.findings
    assert f.severity == Severity.LOW and f.confidence == 0.6 and f.cwe == ["CWE-259"] and f.category == "secrets"
    assert (root / "a.py").read_bytes()[f.evidence.span.start_byte : f.evidence.span.end_byte] == b"'hunter2'"  # type: ignore[union-attr, index]


def test_bandit_and_opengrep_reports_of_one_line_merge(tmp_path: Path) -> None:
    _, found = run_bandit("test", FIXTURES / "multilang-vulnerable", ["app.py"], tmp_path / "w")
    sql = next(f for f in found if f.check_id == "bandit.B608")
    twin = sql.model_copy(update={"id": "x" * 64, "source_tool": "opengrep", "sources": [sql.sources[0].model_copy(update={"tool": "opengrep"})]})
    merged = normalise([sql, twin])
    assert len(merged) == 1 and {s.tool for s in merged[0].sources} == {"bandit", "opengrep"}


def test_coverage_counts_bandit_as_having_examined_python_files(tmp_path: Path) -> None:
    repo = FIXTURES / "multilang-vulnerable"
    run, _ = run_bandit("test", repo, python_files(repo), tmp_path / "w")
    entry = next(e for e in build_coverage(list_files(repo), [run]).files if e.path == "app.py")
    assert "bandit" in entry.examined_by
