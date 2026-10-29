"""The combined verdict, report.json, security-view.json and the `vibesecure graph` command."""

import json
from pathlib import Path

import pytest

from tests.test_classify import Scripted
from tests.test_l2_engine import FIXTURES, scripted
from vibesecure.cli.main import EXIT_CLEAN, EXIT_USAGE, main, show_graph
from vibesecure.graph.sqlite_store import SqliteGraphStore
from vibesecure.graph.view import build_security_view
from vibesecure.l0.coverage import build_coverage, list_files
from vibesecure.l0.scan import L0Result
from vibesecure.l0.types import ToolRun, ToolStatus
from vibesecure.l1.pipeline import L1Result, ModelSetup, run_l1
from vibesecure.l2 import L2Result, run_l2
from vibesecure.l2.engine import CheckRun
from vibesecure.model.budget import Budget
from vibesecure.report.json_report import GRAPH_FILE, REPORT_FILE, STATS_FILE, VIEW_FILE, build_report, build_run_stats, write_outputs
from sarif_pydantic import Level, load
from vibesecure.report.html import HTML_FILE
from vibesecure.report.sarif import SARIF_FILE, build_sarif, write_sarif
from vibesecure.report.verdict import INCOMPLETE, ISSUES_FOUND, NO_ISSUES, combined_verdict
from vibesecure.report.terminal import format_node, format_paths, format_view

ROUTES = FIXTURES / "l2-routes"
RULES = [("verify", "auth_check", False, []), ("insert", "db_write", False, ["0"]), ("delete", "db_write", False, []), ("select", "db_read", True, [])]
PACKAGES = {"express": "http_server", "jsonwebtoken": "auth", "@supabase/supabase-js": "db_client"}


def l0_for(files: list[str], runs: list[ToolRun] | None = None) -> L0Result:
    ok = [ToolRun(tool="opengrep", status=ToolStatus.OK, scanned_files=[f for f in files if f.endswith((".ts", ".py"))])]
    return L0Result(findings=[], runs=runs if runs is not None else ok, coverage=build_coverage(files, runs if runs is not None else ok))


def scan_to(out: Path, repo: Path = ROUTES) -> tuple[L0Result, L1Result, L2Result]:
    """L1 and L2 on `repo` with recorded model answers, the graph kept in out/graph.db."""
    out.mkdir(parents=True, exist_ok=True)
    files = list_files(repo)
    store, adapter = SqliteGraphStore(out / GRAPH_FILE), Scripted(scripted(RULES, PACKAGES))
    l0 = l0_for(files)
    l1 = run_l1(repo, files, store, None, l0=l0, models=ModelSetup(adapter, None, "test/model", "none", "t"), budget=Budget(), fetch=None, work_dir=out / "w")
    l2 = run_l2(store, repo, adapter=adapter, budget=l1.budget, model="test/model", labelled=bool(l1.labels.labels))
    store.close()
    return l0, l1, l2


@pytest.fixture(scope="module")
def scanned(tmp_path_factory: pytest.TempPathFactory) -> tuple[Path, L0Result, L1Result, L2Result]:
    out = tmp_path_factory.mktemp("scan")
    return (out, *scan_to(out))


# ---------------------------------------------------------------------------------------- verdict


def test_findings_decide_the_verdict(scanned: tuple[Path, L0Result, L1Result, L2Result]) -> None:
    _, l0, _, l2 = scanned
    v = combined_verdict(l0, l2)
    assert v.status == ISSUES_FOUND and v.counts == {"high": 2, "medium": 1} and v.did_not_run == []
    assert v.text == "ISSUES FOUND: 2 high, 1 medium (3 from checks over the repo map, 0 from code scanners)"


def test_a_scan_where_something_did_not_run_is_incomplete_not_clean() -> None:
    nothing = L2Result(runs=[CheckRun("route-without-auth", "t", not_run="needs labelled library calls (none was labelled)")])
    v = combined_verdict(l0_for(["a.ts"]), nothing)
    assert v.status == INCOMPLETE and "route-without-auth did not run" in v.text and "no issues found in what ran" in v.text
    broken = l0_for(["a.ts"], runs=[ToolRun(tool="gitleaks", status=ToolStatus.FAILED, detail="boom")])
    assert combined_verdict(broken, L2Result()).status == INCOMPLETE and "gitleaks (code scanner)" in combined_verdict(broken, L2Result()).did_not_run


def test_only_a_scan_where_everything_ran_can_say_no_issues_and_never_says_clean() -> None:
    v = combined_verdict(l0_for(["a.ts", "b.go"]), L2Result(runs=[CheckRun("c", "t")]))
    assert v.status == NO_ISSUES and v.text.startswith("NO ISSUES FOUND in what was analysed") and "clean" not in v.text.lower()
    assert "1 file(s) were not analysed" in v.text  # the Go file has no scanner coverage


def test_findings_with_something_not_run_say_the_result_is_partial(scanned: tuple[Path, L0Result, L1Result, L2Result]) -> None:
    _, l0, _, l2 = scanned
    partial = L2Result(findings=l2.findings, runs=[*l2.runs, CheckRun("extra", "t", not_run="because")])
    assert "partial, 1 scanner(s) or check(s) did not run" in combined_verdict(l0, partial).text


# ---------------------------------------------------------------------------------- report.json


def test_report_json_has_the_verdict_findings_checks_coverage_and_model_use(scanned: tuple[Path, L0Result, L1Result, L2Result]) -> None:
    out, l0, l1, l2 = scanned
    view = build_security_view(SqliteGraphStore(out / GRAPH_FILE))
    paths = write_outputs(out, ROUTES, combined_verdict(l0, l2), l0, l1, l2, view)
    assert [p.name for p in paths] == [REPORT_FILE, SARIF_FILE, HTML_FILE, VIEW_FILE, STATS_FILE, GRAPH_FILE]
    report = json.loads((out / REPORT_FILE).read_text(encoding="utf-8"))
    assert report["format"] == "vibesecure.report/1" and report["verdict"]["status"] == "issues_found" and report["tool"]["name"] == "vibesecure"
    assert [f["check_id"] for f in report["findings"]] == ["route-without-auth", "route-without-auth", "secret-env-fails-open"]
    first = report["findings"][0]
    assert first["layer"] == "l2" and first["fix_type"] == "generated" and first["needs_verification"] is True and first["evidence"]["span"]["start_byte"] is not None
    assert {c["id"]: c["ran"] for c in report["checks"]} == {"route-without-auth": True, "table-without-rls": True, "untrusted-input-to-memory-or-tool": True, "auth-after-risky-work": True, "untrusted-content-steers-privileged-model": True, "untrusted-input-to-dangerous-call": True, "prompt-only-constraint": True, "lethal-trifecta": True, "unbounded-agent-loop": True, "memory-shared-across-users": True, "secret-env-fails-open": True, "unlocked-shared-state": True, "check-fails-open": True, "tool-acts-with-app-privilege": True, "model-call-without-output-limit": True, "model-call-without-timeout": True, "route-model-call-without-rate-limit": True, "telemetry-sends-data-out": True, "agent-started-without-visible-limits": True, "credentials-saved-in-plain-file": True}
    assert report["model_use"]["calls"] > 0 and report["model_use"]["cost_usd"] >= 0 and "label-symbols" in report["model_use"]["by_step"]
    assert report["coverage"]["call_sites"] > 0 and report["outputs"] == {"graph": GRAPH_FILE, "graph_page": HTML_FILE, "security_view": VIEW_FILE, "sarif": SARIF_FILE, "run_stats": STATS_FILE}


def test_the_reports_are_the_same_for_the_same_scan(tmp_path: Path) -> None:
    texts = []
    for name in ("a", "b"):
        out = tmp_path / name
        l0, l1, l2 = scan_to(out)
        view = build_security_view(SqliteGraphStore(out / GRAPH_FILE))
        write_outputs(out, ROUTES, combined_verdict(l0, l2), l0, l1, l2, view)
        report = json.loads((out / REPORT_FILE).read_text(encoding="utf-8"))
        report["model_use"].pop("cost_usd")  # a recorded model reports a fixed cost; the rest must match exactly
        texts.append((json.dumps(report, sort_keys=True), (out / VIEW_FILE).read_text(encoding="utf-8")))
    assert texts[0] == texts[1]


def test_report_json_lists_what_the_judge_suppressed_with_the_code_that_prevents_it(scanned: tuple[Path, L0Result, L1Result, L2Result]) -> None:
    _, l0, l1, l2 = scanned
    finding = l2.findings[0]
    with_suppressed = L2Result(findings=[], suppressed=[(finding, "if (!user) return 401")], runs=l2.runs)
    report = build_report(ROUTES, combined_verdict(l0, with_suppressed), l0, l1, with_suppressed)
    assert report["suppressed"][0]["prevented_by"] == "if (!user) return 401" and report["suppressed"][0]["finding"]["id"] == finding.id


# -------------------------------------------------------------------------------- security-view.json


def test_the_view_file_is_small_and_has_the_findings_on_their_nodes(scanned: tuple[Path, L0Result, L1Result, L2Result]) -> None:
    out, *_ = scanned
    view = json.loads((out / VIEW_FILE).read_text(encoding="utf-8")) if (out / VIEW_FILE).exists() else None
    if view is None:  # written by the test above; build it here when run alone
        view = json.loads(build_security_view(SqliteGraphStore(out / GRAPH_FILE)).model_dump_json())
    assert view["format"] == "vibesecure.security-view/1" and len(view["nodes"]) < view["graph_nodes"]
    routes = {n["label"]: n for n in view["nodes"] if n["kind"] == "entry"}
    assert set(routes) == {"GET /health", "GET /api/me", "POST /api/notes", "DELETE /api/notes/:id"}
    assert routes["DELETE /api/notes/:id"]["worst"] == "high" and routes["GET /api/me"]["findings"] == [] and routes["GET /health"]["findings"] == []
    guard = {n["label"] for n in view["nodes"] if n["kind"] == "guard"}
    assert any("requireUser" in g for g in guard) and any("logRequest" in g for g in guard)


# ------------------------------------------------------------------------------- vibesecure graph


def test_graph_command_prints_the_sections_and_the_finding_paths(scanned: tuple[Path, L0Result, L1Result, L2Result], capsys: pytest.CaptureFixture[str]) -> None:
    out, *_ = scanned
    assert show_graph(out) == EXIT_CLEAN
    text = capsys.readouterr().out
    for heading in ("ENTRY POINTS (4)", "GUARDS", "RISKY OPERATIONS", "FINDING PATHS (3)"):
        assert heading in text
    assert "DELETE /api/notes/:id" in text and "[high] 1 finding(s): route-without-auth" in text
    assert "guarded_by -> guard: logRequest" in text and "reaches -> db_write" in text


def test_graph_command_node_paths_kind_and_json_options(scanned: tuple[Path, L0Result, L1Result, L2Result], capsys: pytest.CaptureFixture[str]) -> None:
    out, *_ = scanned
    show_graph(out, node="DELETE /api/notes/:id")
    node_text = capsys.readouterr().out
    assert "kind: entry" in node_text and "findings:" in node_text and "goes to:" in node_text and "route-without-auth" in node_text
    show_graph(out, paths=True)
    assert capsys.readouterr().out.startswith("FINDING PATHS (3)")
    show_graph(out, kind="guard")
    only_guards = capsys.readouterr().out
    assert "GUARDS" in only_guards and "ENTRY POINTS" not in only_guards
    show_graph(out, as_json=True)
    assert json.loads(capsys.readouterr().out)["format"] == "vibesecure.security-view/1"


def test_graph_command_says_when_a_name_is_ambiguous_or_unknown(scanned: tuple[Path, L0Result, L1Result, L2Result], capsys: pytest.CaptureFixture[str]) -> None:
    out, *_ = scanned
    show_graph(out, node="/api/")
    assert "nodes match '/api/'" in capsys.readouterr().out
    show_graph(out, node="no such thing")
    assert "No node in the security view matches" in capsys.readouterr().out


def test_graph_command_without_a_scan_is_a_usage_error(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert show_graph(tmp_path / "nothing") == EXIT_USAGE and "no scan found" in capsys.readouterr().err
    assert main(["graph", str(tmp_path / "nothing")]) == EXIT_USAGE


def test_the_graph_command_is_reachable_from_the_cli(scanned: tuple[Path, L0Result, L1Result, L2Result], capsys: pytest.CaptureFixture[str]) -> None:
    out, *_ = scanned
    assert main(["graph", str(out), "--kind", "guard"]) == EXIT_CLEAN
    text = capsys.readouterr().out
    assert "GUARDS" in text and "ENTRY POINTS" not in text


def test_formatting_helpers_work_on_a_view_directly(scanned: tuple[Path, L0Result, L1Result, L2Result]) -> None:
    out, *_ = scanned
    view = build_security_view(SqliteGraphStore(out / GRAPH_FILE))
    assert format_view(view).startswith("Security view:") and format_paths(view).startswith("FINDING PATHS (3)") and "GET /health" in format_view(view)
    assert "No node" in format_node(view, "zzz")


# ------------------------------------------------------------------------------------------- SARIF


def test_sarif_has_one_result_per_finding_with_the_stable_id_and_location(scanned: tuple[Path, L0Result, L1Result, L2Result]) -> None:
    out, l0, _, l2 = scanned
    write_sarif(out / SARIF_FILE, l0, l2)
    raw = json.loads((out / SARIF_FILE).read_text(encoding="utf-8"))
    assert raw["version"] == "2.1.0" and raw["$schema"].endswith("sarif-2.1.0.json")
    run = load(out / SARIF_FILE).runs[0]  # reads back through the SARIF models
    assert run.tool.driver.name == "vibesecure" and [r.id for r in run.tool.driver.rules or []] == ["route-without-auth", "secret-env-fails-open"]
    results = run.results or []
    assert len(results) == 3 and {r.rule_id for r in results} == {"route-without-auth", "secret-env-fails-open"}
    first, ids = results[0], {f.id for f in l2.findings}
    assert {r.partial_fingerprints["vibesecure/stableId/v1"] for r in results if r.partial_fingerprints} == ids
    assert first.level == Level.ERROR and first.properties and first.properties["fixType"] == "generated" and first.properties["needsVerification"] is True
    region = first.locations[0].physical_location.region  # type: ignore[index, union-attr]
    assert region and region.start_line and region.byte_offset is not None and not first.locations[0].physical_location.artifact_location.uri.startswith("/")  # type: ignore[index, union-attr]


def test_sarif_lists_suppressed_findings_as_suppressed_with_the_preventing_code(scanned: tuple[Path, L0Result, L1Result, L2Result]) -> None:
    _, l0, _, l2 = scanned
    sarif = build_sarif(l0, L2Result(findings=[], suppressed=[(l2.findings[0], "if (!user) return 401")], runs=l2.runs))
    (result,) = sarif.runs[0].results or []
    assert result.suppression and result.suppression.kind == "inSource" and "if (!user) return 401" in (result.suppression.justification or "")


def test_sarif_is_the_same_for_the_same_scan_and_empty_when_nothing_was_found(tmp_path: Path) -> None:
    texts = []
    for name in ("a", "b"):
        _, l0, _, l2 = (lambda o: (o, *scan_to(o)))(tmp_path / name)
        texts.append(build_sarif(l0, l2).model_dump_json(by_alias=True, exclude_none=True))
    assert texts[0] == texts[1]
    assert build_sarif(l0_for(["a.ts"]), L2Result()).runs[0].results == []


def test_run_stats_has_time_and_cost_per_phase_and_step_and_report_json_does_not(scanned: tuple[Path, L0Result, L1Result, L2Result]) -> None:
    _, l0, l1, _ = scanned
    stats = build_run_stats(l0, l1, l0_seconds=1.25, l2_seconds=0.5)
    assert stats["format"] == "vibesecure.run-stats/1" and stats["seconds"]["l0_scanners"] == 1.25 and stats["seconds"]["l2_checks"] == 0.5
    assert any(k.startswith("l1: ") for k in stats["seconds"]) and stats["cap_usd"] == 2.0
    assert "label-symbols" in stats["model_steps"] and set(stats["model_steps"]["label-symbols"]) == {"calls", "cost_usd", "call_seconds"}
    report = build_report(ROUTES, combined_verdict(l0, L2Result()), l0, l1, L2Result())
    assert "seconds" not in json.dumps(report) and "timings" not in report  # report.json stays the same between runs

