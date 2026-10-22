"""Grype runner and output parser (second-opinion CVEs on the same packages OSV-Scanner reads).

Overlaps with OSV-Scanner by design; the normaliser merges the two by package, version and a
shared advisory ID or alias.
"""

import json
from pathlib import Path
from typing import Any

from vibesecure.l0.common import (
    CONFIDENCE_ADVISORY,
    Parsed,
    ToolOutputError,
    build_finding,
    rel_path,
)
from vibesecure.l0.runner import run
from vibesecure.l0.types import ToolRun, ToolStatus
from vibesecure.schema.evidence import Evidence, SyntaxSpan
from vibesecure.schema.finding import Finding, FixType, Severity

TOOL = "grype"
NETWORK_WARNING = (
    "downloads and refreshes its vulnerability database from grype.anchore.io; no repo content is sent"
)

_SEVERITY = {
    "critical": Severity.CRITICAL,
    "high": Severity.HIGH,
    "medium": Severity.MEDIUM,
    "low": Severity.LOW,
    "negligible": Severity.INFO,
}


def parse_grype(raw: dict[str, Any], root: str) -> Parsed:
    findings: list[Finding] = []
    files: set[str] = set()
    try:
        for match in raw.get("matches", []):
            vuln = match["vulnerability"]
            art = match["artifact"]
            name, version = art["name"], art["version"]
            eco = art.get("language") or art.get("type") or "unknown"
            locations = art.get("locations") or [{"path": ""}]
            # Grype paths are relative to the scanned directory, with a leading slash.
            file = rel_path(locations[0]["path"], root).lstrip("/")
            files.add(file)
            primary = vuln["id"]
            related = [r["id"] for r in match.get("relatedVulnerabilities", [])]
            ids = sorted({primary, *related})
            severity = _SEVERITY.get(str(vuln.get("severity", "")).lower(), Severity.MEDIUM)
            findings.append(
                build_finding(
                    check_id="grype.vulnerable-dependency",
                    tool=TOOL,
                    rule_id=primary,
                    severity=severity,
                    confidence=CONFIDENCE_ADVISORY,
                    title=f"{name} {version}: {primary}",
                    message=f"{name} {version} is affected by {primary}",
                    evidence=Evidence(
                        file=file,
                        start_line=1,
                        end_line=1,
                        span=SyntaxSpan(node_type="file_level", start_byte=0, end_byte=0),
                        extraction_method="grype",
                    ),
                    node_ids=[f"{file}::pkg:{eco}/{name}", f"advisory:{primary}"],
                    fix_type=FixType.MECHANICAL,
                    category="vulnerable-dependency",
                    cwe=sorted({str(c["cwe"]) if isinstance(c, dict) else str(c) for c in vuln.get("cwes") or [] if c}),
                    attrs={
                        "package": name,
                        "version": version,
                        "ecosystem": eco,
                        "advisory_ids": ids,
                        "aliases": ids,
                        "fix_versions": list(vuln.get("fix", {}).get("versions", [])),
                    },
                )
            )
    except (KeyError, TypeError, ValueError) as exc:
        raise ToolOutputError(f"unexpected grype output: {exc!r}") from exc
    return Parsed(findings, sorted(files), [])


def run_grype(
    binary: Path,
    version: str,
    target: Path,
    work_dir: Path,
    cache_dir: Path,
    timeout: float = 900.0,
) -> tuple[ToolRun, list[Finding]]:
    work_dir.mkdir(parents=True, exist_ok=True)
    report = work_dir / "grype.json"
    report.unlink(missing_ok=True)
    # Our own config: Grype would otherwise also read .grype.yaml from the working dir or home.
    config = work_dir / "grype.yaml"
    config.write_text("check-for-app-update: false\n", encoding="utf-8")
    cmd = [str(binary), f"dir:{target}", "-c", str(config), "-o", "json", "--file", str(report), "-q"]
    env = {
        "GRYPE_CHECK_FOR_APP_UPDATE": "false",
        "GRYPE_DB_CACHE_DIR": str(cache_dir / "grype-db"),
    }
    result = run(cmd, cwd=work_dir, timeout=timeout, env_extra=env)
    warnings = [NETWORK_WARNING]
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
        parsed = parse_grype(json.loads(report.read_text(encoding="utf-8")), str(target))
    except (json.JSONDecodeError, ToolOutputError) as exc:
        return ToolRun(
            tool=TOOL, version=version, status=ToolStatus.FAILED, detail=str(exc),
            duration_s=result.duration_s, warnings=warnings,
        ), []  # fmt: skip
    return ToolRun(
        tool=TOOL, version=version, status=ToolStatus.OK, duration_s=result.duration_s,
        scanned_files=parsed.scanned_files, warnings=warnings,
    ), parsed.findings  # fmt: skip
