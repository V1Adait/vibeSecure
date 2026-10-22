"""Grype, Trivy, zizmor and actionlint parsers, against REAL recorded output (tests/data/recorded).

The recordings were made on a copy of fixtures/multilang-vulnerable in <scratch>/target2, with
the tools run from <scratch>/work2.
"""

import json
from pathlib import Path
from typing import Any

from vibesecure.l0.actionlint import parse_actionlint
from vibesecure.l0.common import line_span
from vibesecure.l0.grype import parse_grype
from vibesecure.l0.normaliser import normalise
from vibesecure.l0.osv_scanner import parse_osv
from vibesecure.l0.trivy import parse_trivy
from vibesecure.l0.zizmor import CI_INJECTION, parse_zizmor
from vibesecure.schema.finding import Severity

DATA = Path(__file__).parent / "data" / "recorded"
FIXTURE = Path(__file__).parent.parent / "fixtures" / "multilang-vulnerable"


def load(name: str) -> Any:
    return json.loads((DATA / name).read_text(encoding="utf-8"))


def target_root() -> str:
    root: str = load("grype.json")["source"]["target"]
    return root


def test_grype_recorded_output() -> None:
    parsed = parse_grype(load("grype.json"), target_root())
    assert len(parsed.findings) == 48
    assert parsed.scanned_files == ["requirements.txt"]
    assert {f.attrs["package"] for f in parsed.findings} == {"django", "requests"}
    first = parsed.findings[0]
    assert first.evidence.file == "requirements.txt"
    assert first.fix_type == "mechanical"
    hmr = next(f for f in parsed.findings if f.sources[0].rule_id == "GHSA-hmr4-m2h5-33qx")
    assert hmr.severity == Severity.CRITICAL
    assert "CVE-2020-7471" in hmr.attrs["aliases"]  # type: ignore[operator]


def test_grype_and_osv_merge_on_shared_advisory() -> None:
    osv_root: str = load("osv.json")["results"][0]["source"]["path"].rsplit("/", 1)[0]
    osv = parse_osv(load("osv.json"), osv_root).findings
    grype = parse_grype(load("grype.json"), target_root()).findings
    merged = normalise(osv + grype)
    both = [f for f in merged if {s.tool for s in f.sources} == {"osv-scanner", "grype"}]
    assert both, "no OSV/Grype pair was merged on a shared advisory"
    assert len(merged) < len(osv) + len(grype)
    hmr = next(f for f in merged if "GHSA-hmr4-m2h5-33qx" in str(f.attrs.get("advisory_ids")))
    assert {s.tool for s in hmr.sources} == {"osv-scanner", "grype"}


def test_trivy_recorded_output() -> None:
    parsed = parse_trivy(load("trivy.json"), target_root())
    checks = {f.sources[0].rule_id for f in parsed.findings}
    assert {"DS-0001", "DS-0002", "DS-0004", "AWS-0107", "AWS-0092"} <= checks
    assert len(parsed.findings) == 16
    assert {"Dockerfile", "infra/main.tf"} <= set(parsed.scanned_files)
    root_user = next(f for f in parsed.findings if f.sources[0].rule_id == "DS-0002")
    assert root_user.evidence.span is not None and root_user.evidence.span.node_type == "file_level"
    assert root_user.category == "container-misconfiguration"
    ssh = next(f for f in parsed.findings if f.sources[0].rule_id == "AWS-0107")
    assert ssh.severity == Severity.HIGH and ssh.category == "iac-misconfiguration"
    assert ssh.node_ids[0] == "infra/main.tf::aws_security_group.web"


def test_line_span_reads_exact_bytes_from_the_file() -> None:
    span = line_span(FIXTURE, "infra/main.tf", 1, 1)
    text = (FIXTURE / "infra" / "main.tf").read_bytes()
    assert span.start_byte == 0
    assert text[span.start_byte : span.end_byte].startswith(b'resource "aws_security_group"')
    assert line_span(FIXTURE, "missing.tf", 1, 1).node_type == "file_level"
    assert line_span(FIXTURE, "infra/main.tf", 999, 999).node_type == "file_level"


def test_zizmor_recorded_output() -> None:
    stderr = (DATA / "zizmor.stderr").read_text(encoding="utf-8")
    parsed = parse_zizmor(load("zizmor.json"), target_root(), stderr)
    idents = sorted(f.sources[0].rule_id for f in parsed.findings)
    assert idents == [
        "artipacked", "dangerous-triggers", "template-injection", "unpinned-uses", "unpinned-uses",
    ]  # fmt: skip
    assert parsed.scanned_files == [".github/workflows/triage.yml"]
    inj = next(f for f in parsed.findings if f.sources[0].rule_id == "template-injection")
    assert inj.category == CI_INJECTION and inj.severity == Severity.HIGH
    assert inj.evidence.file == ".github/workflows/triage.yml"
    assert inj.evidence.span is not None and inj.evidence.span.start_byte is not None
    assert len({f.id for f in parsed.findings}) == 5  # two unpinned-uses get distinct ids


def test_actionlint_recorded_output_and_merge_with_zizmor() -> None:
    root = "/r/target2"
    parsed = parse_actionlint(load("actionlint.json"), root, cwd="/r/work2")
    (finding,) = parsed.findings
    assert finding.evidence.file == ".github/workflows/triage.yml"
    assert finding.category == CI_INJECTION and finding.severity == Severity.HIGH
    zizmor = parse_zizmor(load("zizmor.json"), target_root()).findings
    merged = normalise(zizmor + parsed.findings)
    inj = [f for f in merged if f.category == CI_INJECTION]
    assert len(inj) == 1, "zizmor and actionlint template-injection reports should merge"
    assert {s.tool for s in inj[0].sources} == {"zizmor", "actionlint"}
