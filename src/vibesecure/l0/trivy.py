"""Trivy runner and output parser (Dockerfile, Terraform, Kubernetes and other IaC misconfiguration).

Only the misconfiguration scanner runs: dependency CVEs come from OSV-Scanner and Grype, secrets
from Gitleaks.
"""

import json
from collections import defaultdict
from pathlib import Path
from typing import Any

from vibesecure.l0.common import (
    CONFIDENCE_PATTERN,
    Parsed,
    ToolOutputError,
    build_finding,
    line_span,
    rel_path,
)
from vibesecure.l0.runner import run
from vibesecure.l0.types import ToolRun, ToolStatus
from vibesecure.schema.evidence import Evidence, SyntaxSpan
from vibesecure.schema.finding import Finding, FixType, Severity

TOOL = "trivy"
NETWORK_WARNING = "downloads its misconfiguration check bundle on first use; no repo content is sent"

_SEVERITY = {
    "CRITICAL": Severity.CRITICAL,
    "HIGH": Severity.HIGH,
    "MEDIUM": Severity.MEDIUM,
    "LOW": Severity.LOW,
}


def parse_trivy(raw: dict[str, Any], root: str) -> Parsed:
    findings: list[Finding] = []
    scanned: set[str] = set()
    root_path = Path(root)
    try:
        seen: dict[tuple[str, str, str], int] = defaultdict(int)
        for result in raw.get("Results") or []:
            if result.get("Class") != "config":
                continue
            file = rel_path(result["Target"], root)
            scanned.add(file)
            is_docker = str(result.get("Type", "")).lower() == "dockerfile"
            for mc in result.get("Misconfigurations") or []:
                if mc.get("Status") != "FAIL":
                    continue
                cause = mc.get("CauseMetadata") or {}
                resource = cause.get("Resource") or "<file>"
                start, end = cause.get("StartLine") or 0, cause.get("EndLine") or 0
                if start >= 1 and end >= start:
                    span = line_span(root_path, file, start, end)
                else:
                    # The check applies to the whole file (e.g. "no USER instruction").
                    start, end = 1, 1
                    span = SyntaxSpan(node_type="file_level", start_byte=0, end_byte=0)
                check = mc["ID"]
                seen[(check, file, resource)] += 1
                findings.append(
                    build_finding(
                        check_id=f"trivy.{check}",
                        tool=TOOL,
                        rule_id=check,
                        severity=_SEVERITY.get(str(mc.get("Severity", "")).upper(), Severity.MEDIUM),
                        confidence=CONFIDENCE_PATTERN,
                        title=mc["Title"],
                        message=mc.get("Message") or mc["Title"],
                        evidence=Evidence(
                            file=file, start_line=start, end_line=end, span=span,
                            extraction_method="trivy:misconfig",
                        ),  # fmt: skip
                        node_ids=[
                            f"{file}::{resource}",
                            f"check:{check}",
                            f"#{seen[(check, file, resource)]}",
                        ],
                        fix_type=FixType.GUIDANCE,
                        category="container-misconfiguration" if is_docker else "iac-misconfiguration",
                        attrs={
                            "resource": resource,
                            "resolution": mc.get("Resolution"),
                            "url": mc.get("PrimaryURL"),
                        },
                    )
                )
    except (KeyError, TypeError, ValueError) as exc:
        raise ToolOutputError(f"unexpected trivy output: {exc!r}") from exc
    return Parsed(findings, sorted(scanned), [])


def run_trivy(
    binary: Path,
    version: str,
    target: Path,
    work_dir: Path,
    cache_dir: Path,
    timeout: float = 900.0,
) -> tuple[ToolRun, list[Finding]]:
    work_dir.mkdir(parents=True, exist_ok=True)
    report = work_dir / "trivy.json"
    report.unlink(missing_ok=True)
    cmd = [
        str(binary), "fs",
        "--scanners", "misconfig",
        "--format", "json", "--output", str(report),
        "--disable-telemetry", "--skip-version-check",
        "--ignorefile", "",  # empty disables loading: a repo .trivyignore cannot hide checks
        "--config", "",  # empty disables loading trivy.yaml
        "--cache-dir", str(cache_dir / "trivy"),
        "--exit-code", "0",
        "--timeout", f"{int(timeout)}s",
        "--quiet",
        str(target),
    ]  # fmt: skip
    result = run(cmd, cwd=work_dir, timeout=timeout + 30)
    warnings = [NETWORK_WARNING]
    if (target / ".trivyignore").exists():
        warnings.append("repo contains .trivyignore: ignored")
    if result.timed_out:
        return ToolRun(
            tool=TOOL, version=version, status=ToolStatus.TIMED_OUT,
            detail=f"no result after {timeout:.0f}s", duration_s=result.duration_s, warnings=warnings,
        ), []  # fmt: skip
    if result.returncode != 0 or not report.exists():
        tail = (result.stderr or result.stdout).strip()[-400:]
        return ToolRun(
            tool=TOOL, version=version, status=ToolStatus.FAILED,
            detail=f"exit {result.returncode}: {tail}", duration_s=result.duration_s, warnings=warnings,
        ), []  # fmt: skip
    try:
        parsed = parse_trivy(json.loads(report.read_text(encoding="utf-8")), str(target))
    except (json.JSONDecodeError, ToolOutputError) as exc:
        return ToolRun(
            tool=TOOL, version=version, status=ToolStatus.FAILED, detail=str(exc),
            duration_s=result.duration_s, warnings=warnings,
        ), []  # fmt: skip
    return ToolRun(
        tool=TOOL, version=version, status=ToolStatus.OK, duration_s=result.duration_s,
        scanned_files=parsed.scanned_files, warnings=warnings,
    ), parsed.findings  # fmt: skip
