"""The L2 part of the report and the exit code."""

from pathlib import Path

import pytest

from tests.test_l2_checks import G, route
from tests.test_l2_engine import guarded_route, LOG_CODE, GUARD_CODE, judge_says, l2
from vibesecure.cli.main import EXIT_CLEAN, EXIT_FINDINGS, EXIT_INCOMPLETE, exit_code, print_l2
from vibesecure.l2 import L2Result


def test_findings_decide_the_exit_code_whatever_else_did_not_run(tmp_path: Path) -> None:
    g = G()
    route(g, "delete", "/api/notes/:id", "DELETE")
    result, _ = l2(g, tmp_path)
    assert result.findings and exit_code(True, 0, result) == EXIT_FINDINGS and exit_code(False, 0, result) == EXIT_FINDINGS
    assert exit_code(True, 3, L2Result()) == EXIT_FINDINGS


def test_a_clean_scan_needs_every_scanner_and_every_check_to_have_run(tmp_path: Path) -> None:
    ran, _ = l2(G(), tmp_path)  # nothing to find, all fourteen checks ran
    assert not ran.findings and not ran.not_run and exit_code(True, 0, ran) == EXIT_CLEAN
    assert exit_code(False, 0, ran) == EXIT_INCOMPLETE  # a scanner did not run
    no_key, _ = l2(G(), tmp_path, labelled=False)
    assert no_key.findings == [] and exit_code(True, 0, no_key) == EXIT_INCOMPLETE  # checks that did not run are not "clean"


def test_the_report_lists_findings_with_their_flags_and_the_checks_that_did_not_run(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    g = G()
    route(g, "delete", "/api/notes/:id", "DELETE")
    print_l2(l2(g, tmp_path)[0])
    out = capsys.readouterr().out
    assert "L2 checks" in out and "14 of 14 checks ran, 1 finding(s)" in out
    assert "[high    ] a.ts:1  Route reachable without an authentication check: DELETE /api/notes/:id" in out
    assert "needs verification" in out and "fix: generated" in out and "confidence 0.80" in out
    print_l2(l2(g, tmp_path, labelled=False)[0])
    assert "not run: route-without-auth: needs labelled library calls (none was labelled" in capsys.readouterr().out


def test_the_report_shows_what_the_judge_suppressed_and_the_code_that_prevents_it(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    g = guarded_route(tmp_path, GUARD_CODE, "requireSession")
    print_l2(l2(g, tmp_path, judge_says("mitigated", "if (!user) return res.status(401).end();"))[0])
    out = capsys.readouterr().out
    assert "1 suppressed by the judge" in out and "suppressed:" in out and "if (!user) return res.status(401).end();" in out


def test_a_logging_only_guard_stays_a_finding_in_the_report(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    g = guarded_route(tmp_path, LOG_CODE, "logRequest")
    print_l2(l2(g, tmp_path, judge_says("confirmed"))[0])
    assert "nothing in it checks who is calling" in capsys.readouterr().out
