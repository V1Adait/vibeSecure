"""OSV-Scanner runner and output parser (vulnerable and malicious dependencies).

NEVER add --call-analysis: OSV documents it as running build scripts, and the scanned repo is
hostile. Online mode sends package names and versions to osv.dev and deps.dev; the run records
that as a warning so the user sees it.
"""

import json
import re
from pathlib import Path
from typing import Any, NamedTuple

from vibesecure.l0.common import (
    CONFIDENCE_ADVISORY,
    ToolOutputError,
    build_finding,
    rel_path,
)
from vibesecure.l0.runner import run
from vibesecure.l0.types import ToolRun, ToolStatus
from vibesecure.schema.evidence import Evidence, SyntaxSpan
from pydantic import JsonValue

from vibesecure.schema.finding import Finding, FixType, Severity

TOOL = "osv-scanner"
NETWORK_WARNING = "online mode: package names and versions were sent to osv.dev and deps.dev"

# OSV-Scanner exit codes: 0 = no vulnerabilities, 1 = vulnerabilities found, 128 = no packages.
_EXIT_OK = {0, 1}
_EXIT_NO_PACKAGES = 128

_SCANNED_LINE = re.compile(r"Scanned (.+?) file and found (\d+) package")


class ParsedOsv(NamedTuple):
    findings: list[Finding]
    manifests: list[str]


def _severity(max_severity: str | None, advisory_id: str) -> Severity:
    if advisory_id.startswith("MAL-"):
        return Severity.CRITICAL
    try:
        score = float(max_severity or "")
    except ValueError:
        return Severity.MEDIUM  # advisory published without a CVSS score: do not guess low
    if score >= 9.0:
        return Severity.CRITICAL
    if score >= 7.0:
        return Severity.HIGH
    if score >= 4.0:
        return Severity.MEDIUM
    return Severity.LOW if score > 0 else Severity.INFO


def parse_osv(raw: dict[str, Any], root: str) -> ParsedOsv:
    findings: list[Finding] = []
    manifests: list[str] = []
    try:
        for res in raw.get("results", []):
            file = rel_path(res["source"]["path"], root)
            manifests.append(file)
            for pkg in res["packages"]:
                info = pkg["package"]
                name, version, eco = info["name"], info["version"], info["ecosystem"]
                summaries = {v["id"]: v.get("summary", "") for v in pkg.get("vulnerabilities", [])}
                for group in pkg.get("groups", []):
                    ids = sorted(group["ids"])
                    primary = ids[0]
                    malicious = primary.startswith("MAL-")
                    severity = _severity(group.get("max_severity"), primary)
                    summary = next((summaries[i] for i in ids if summaries.get(i)), "")
                    check_id = "osv.malicious-package" if malicious else "osv.vulnerable-dependency"
                    findings.append(
                        build_finding(
                            check_id=check_id,
                            tool=TOOL,
                            rule_id=primary,
                            severity=severity,
                            confidence=CONFIDENCE_ADVISORY,
                            title=f"{name} {version}: {primary}",
                            message=summary or f"{name} {version} is affected by {primary}",
                            evidence=Evidence(
                                file=file,
                                start_line=1,
                                end_line=1,
                                span=SyntaxSpan(node_type="file_level", start_byte=0, end_byte=0),
                                extraction_method="osv-scanner",
                            ),
                            node_ids=[f"{file}::pkg:{eco}/{name}", f"advisory:{primary}"],
                            fix_type=FixType.MECHANICAL,
                            category="malicious-dependency" if malicious else "vulnerable-dependency",
                            attrs={
                                "package": name,
                                "version": version,
                                "ecosystem": eco,
                                "advisory_ids": ids,
                                "aliases": sorted(group.get("aliases", [])),
                                "max_cvss": group.get("max_severity") or None,
                                # the lockfile's groups for this package ("dev" for npm, Poetry, uv); empty = production
                                "dependency_groups": list[JsonValue](sorted(str(g) for g in pkg.get("dependency_groups") or [])),
                            },
                        )
                    )
    except (KeyError, TypeError, ValueError) as exc:
        raise ToolOutputError(f"unexpected osv-scanner output: {exc!r}") from exc
    return ParsedOsv(findings, manifests)


def run_osv_scanner(
    binary: Path,
    version: str,
    target: Path,
    work_dir: Path,
    timeout: float = 600.0,
) -> tuple[ToolRun, list[Finding]]:
    work_dir.mkdir(parents=True, exist_ok=True)
    report = work_dir / "osv.json"
    report.unlink(missing_ok=True)
    # Our own (empty) config, so an osv-scanner.toml in the scanned repo cannot ignore advisories.
    config = work_dir / "osv-scanner.toml"
    config.write_text("", encoding="utf-8")
    cmd = [
        str(binary), "scan", "source",
        "--format", "json", "--output-file", str(report),
        "--config", str(config),
        "-r", str(target),
    ]  # fmt: skip
    result = run(cmd, cwd=work_dir, timeout=timeout)
    warnings = [NETWORK_WARNING]
    if (target / "osv-scanner.toml").exists():
        warnings.append("repo contains osv-scanner.toml: ignored")
    if result.timed_out:
        return ToolRun(
            tool=TOOL, version=version, status=ToolStatus.TIMED_OUT,
            detail=f"no result after {timeout:.0f}s", duration_s=result.duration_s,
            warnings=warnings,
        ), []  # fmt: skip
    scanned = [
        rel_path(m.group(1), str(target))
        for m in _SCANNED_LINE.finditer(result.stdout + "\n" + result.stderr)
    ]
    if result.returncode == _EXIT_NO_PACKAGES and not report.exists():
        return ToolRun(
            tool=TOOL, version=version, status=ToolStatus.NOTHING_TO_SCAN,
            detail="no package manifests or lockfiles found", duration_s=result.duration_s,
            warnings=warnings,
        ), []  # fmt: skip
    if result.returncode not in _EXIT_OK or not report.exists():
        tail = (result.stderr or result.stdout).strip()[-400:]
        return ToolRun(
            tool=TOOL, version=version, status=ToolStatus.FAILED,
            detail=f"exit {result.returncode}: {tail}", duration_s=result.duration_s,
            warnings=warnings,
        ), []  # fmt: skip
    try:
        parsed = parse_osv(json.loads(report.read_text(encoding="utf-8")), str(target))
    except (json.JSONDecodeError, ToolOutputError) as exc:
        return ToolRun(
            tool=TOOL, version=version, status=ToolStatus.FAILED, detail=str(exc),
            duration_s=result.duration_s, warnings=warnings,
        ), []  # fmt: skip
    return ToolRun(
        tool=TOOL, version=version, status=ToolStatus.OK, duration_s=result.duration_s,
        scanned_files=sorted(set(scanned) | set(parsed.manifests)), warnings=warnings,
    ), parsed.findings  # fmt: skip
