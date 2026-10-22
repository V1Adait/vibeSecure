"""Parsers are tested against REAL tool output recorded from actual runs (tests/data/recorded)."""

import json
from pathlib import Path
from typing import Any

import pytest

from vibesecure.l0.common import ToolOutputError, rel_path
from vibesecure.l0.gitleaks import parse_gitleaks
from vibesecure.l0.opengrep import own_rule_id, parse_opengrep
from vibesecure.l0.osv_scanner import parse_osv
from vibesecure.schema.finding import Severity

DATA = Path(__file__).parent / "data" / "recorded"


def load(name: str) -> Any:
    return json.loads((DATA / name).read_text(encoding="utf-8"))


def osv_root() -> str:
    path: str = load("osv.json")["results"][0]["source"]["path"]
    return path.rsplit("/", 1)[0]


def test_rel_path_handles_absolute_backslash_and_dot_prefix() -> None:
    assert rel_path("C:\\x\\repo\\a\\b.py", "C:/x/repo") == "a/b.py"
    assert rel_path("./a/b.py", "/anything") == "a/b.py"
    assert rel_path("a/b.py", "/anything") == "a/b.py"


def test_opengrep_rule_id_strips_config_path_prefix() -> None:
    assert (
        own_rule_id("C.Users.ecrir.vibeSecure.rules.python.vibesecure.py.sql-injection")
        == "vibesecure.py.sql-injection"
    )
    assert own_rule_id("some.other.rule") == "some.other.rule"


def test_opengrep_recorded_output() -> None:
    parsed = parse_opengrep(load("opengrep.json"), "/ignored")
    ids = sorted(f.check_id for f in parsed.findings)
    assert ids == sorted(
        [
            "vibesecure.py.sql-injection",
            "vibesecure.py.command-injection",
            "vibesecure.py.unsafe-deserialisation",
            "vibesecure.py.llm-output-to-exec",
            "vibesecure.js.command-injection",
            "vibesecure.js.sql-injection",
            "vibesecure.js.next-public-secret",
        ]
    )
    # Only the files with rules were scanned: Go, C#, C and SQL files are NOT in this list.
    assert sorted(parsed.scanned_files) == ["app.py", "server.js"]
    sqli = next(f for f in parsed.findings if f.check_id == "vibesecure.py.sql-injection")
    assert sqli.evidence.file == "app.py"
    assert sqli.node_ids == ["app.py::user", "#1"]
    assert sqli.evidence.span is not None and sqli.evidence.span.start_byte is not None
    assert sqli.severity == Severity.HIGH
    assert sqli.cwe == ["CWE-89"] and sqli.category == "injection"
    assert sqli.attrs["dataflow"] is True


def test_opengrep_ids_ignore_line_shifts() -> None:
    raw = load("opengrep.json")
    before = {f.id for f in parse_opengrep(raw, "").findings}
    shifted = json.loads(json.dumps(raw))
    for r in shifted["results"]:
        r["start"]["line"] += 40
        r["end"]["line"] += 40
        r["start"]["offset"] += 900
        r["end"]["offset"] += 900
    after = {f.id for f in parse_opengrep(shifted, "").findings}
    assert before == after


def test_opengrep_same_rule_twice_in_one_function_gets_distinct_ids() -> None:
    raw = load("opengrep.json")
    first = next(r for r in raw["results"] if r["path"] == "app.py")
    second = json.loads(json.dumps(first))
    second["start"]["offset"] += 5
    second["end"]["offset"] += 5
    raw["results"] = [first, second]
    findings = parse_opengrep(raw, "").findings
    assert len({f.id for f in findings}) == 2


def test_opengrep_unexpected_shape_is_an_error_not_silence() -> None:
    with pytest.raises(ToolOutputError):
        parse_opengrep({"results": [{"check_id": "x"}], "paths": {"scanned": []}}, "")
    with pytest.raises(ToolOutputError):
        parse_opengrep({"nonsense": True}, "")


def test_gitleaks_never_holds_the_secret() -> None:
    for name, hist in (("gitleaks-git.json", True), ("gitleaks-dir.json", False)):
        raw_text = (DATA / name).read_text(encoding="utf-8")
        assert "ghp_" not in raw_text  # the recording itself was made with --redact
        for f in parse_gitleaks(load(name), "/x", in_history=hist).findings:
            assert "ghp_" not in f.model_dump_json()


def test_gitleaks_history_finds_the_deleted_secret_and_dir_does_not() -> None:
    hist = parse_gitleaks(load("gitleaks-git.json"), "/x", in_history=True).findings
    tree = parse_gitleaks(load("gitleaks-dir.json"), "/x", in_history=False).findings
    assert {f.evidence.file for f in hist} == {".env", "old_config.txt"}
    assert {f.evidence.file for f in tree} == {".env"}
    pat = next(f for f in hist if f.evidence.file == ".env")
    assert pat.check_id == "gitleaks.github-pat"
    assert pat.severity == Severity.HIGH
    assert pat.attrs["in_history"] is True and pat.attrs["commit"]
    assert pat.evidence.span is not None and pat.evidence.span.start_col == 14


def test_gitleaks_same_secret_has_same_id_in_tree_and_history() -> None:
    hist = parse_gitleaks(load("gitleaks-git.json"), "/x", in_history=True).findings
    tree = parse_gitleaks(load("gitleaks-dir.json"), "/x", in_history=False).findings
    hist_ids = {f.id for f in hist if f.evidence.file == ".env"}
    assert hist_ids == {f.id for f in tree}


def test_osv_recorded_output() -> None:
    parsed = parse_osv(load("osv.json"), osv_root())
    assert parsed.manifests == ["requirements.txt", "requirements.txt"]
    pkgs = {f.attrs["package"] for f in parsed.findings}
    assert {"django", "requests", "urllib3", "idna", "certifi"} <= pkgs
    django = [f for f in parsed.findings if f.attrs["package"] == "django"]
    assert len(django) == 43  # one finding per advisory group, aliases collapsed
    assert all(f.fix_type == "mechanical" for f in django)
    assert all(f.evidence.file == "requirements.txt" for f in parsed.findings)
    cert = next(f for f in parsed.findings if f.attrs["package"] == "certifi")
    assert cert.severity == Severity.CRITICAL  # CVSS 9.1
    assert len({f.id for f in parsed.findings}) == len(parsed.findings)


def test_osv_malicious_package_is_critical() -> None:
    raw = load("osv.json")
    raw["results"] = [raw["results"][0]]
    group = raw["results"][0]["packages"][0]["groups"][0]
    group["ids"] = ["MAL-2024-1"]
    group["max_severity"] = ""
    findings = parse_osv(raw, osv_root()).findings
    mal = next(f for f in findings if f.check_id == "osv.malicious-package")
    assert mal.severity == Severity.CRITICAL


def test_osv_unscored_advisory_is_medium_not_low() -> None:
    raw = load("osv.json")
    raw["results"] = [raw["results"][0]]
    raw["results"][0]["packages"][0]["groups"][0]["max_severity"] = ""
    findings = parse_osv(raw, osv_root()).findings
    first = next(f for f in findings if "PYSEC-2019-10" in str(f.attrs["advisory_ids"]))
    assert first.severity == Severity.MEDIUM


def test_opengrep_partial_parse_errors_become_short_warnings() -> None:
    raw = load("opengrep.json")
    def span(line: int) -> dict[str, Any]:
        return {
            "path": "/r/repo/backend/costs.py",
            "start": {"line": line, "col": 1, "offset": 0},
            "end": {"line": line, "col": 5, "offset": 4},
        }

    raw["errors"] = [
        {"type": ["PartialParsing", [span(1), span(9)]], "level": "warn"},
        {"type": "Timeout", "path": "/r/repo/big.py"},
    ]
    warnings = parse_opengrep(raw, "/r/repo").warnings
    assert warnings == [
        "PartialParsing: backend/costs.py (2 unparsed span(s); rules may miss code there)",
        "Timeout: big.py (1 unparsed span(s); rules may miss code there)",
    ]
