"""zizmor runner and output parser (GitHub Actions security: template injection, dangerous
triggers, unpinned actions, credential persistence).

Runs --offline (no GitHub API calls, no token) and never with --fix: we do not write to the repo.
"""

import json
import re
from collections import defaultdict
from pathlib import Path
from typing import Any

from vibesecure.l0.common import Parsed, ToolOutputError, build_finding, rel_path
from vibesecure.l0.runner import run
from vibesecure.l0.types import ToolRun, ToolStatus
from vibesecure.schema.evidence import Evidence, SyntaxSpan
from vibesecure.schema.finding import Finding, FixType, Severity

TOOL = "zizmor"

_SEVERITY = {
    "high": Severity.HIGH,
    "medium": Severity.MEDIUM,
    "low": Severity.LOW,
    "informational": Severity.INFO,
}
_CONFIDENCE = {"high": 0.9, "medium": 0.7, "low": 0.5}
_COMPLETED = re.compile(r"completed (.+?)\s*$", re.MULTILINE)
_ANSI = re.compile(r"\x1b\[[0-9;]*m")

# zizmor and actionlint both report template injection; a shared category lets the normaliser
# merge them into one finding.
CI_INJECTION = "ci-injection"


def _path(key: Any) -> str:
    local = key.get("Local", {}) if isinstance(key, dict) else {}
    return str(local.get("given_path") or local.get("verbatim_path") or "")


def _route(symbolic: dict[str, Any]) -> str:
    parts: list[str] = []
    for step in (symbolic.get("route") or {}).get("route", []):
        if "Key" in step:
            parts.append(str(step["Key"]))
        elif "Index" in step:
            parts.append(f"[{step['Index']}]")
    return ".".join(parts).replace(".[", "[") or "<file>"


def parse_zizmor(items: list[dict[str, Any]], root: str, stderr: str = "") -> Parsed:
    findings: list[Finding] = []
    try:
        seen: dict[tuple[str, str, str], int] = defaultdict(int)
        for item in items:
            locs = item["locations"]
            loc = next((x for x in locs if x["symbolic"].get("kind") == "Primary"), locs[0])
            file = rel_path(_path(loc["symbolic"]["key"]), root)
            concrete = loc["concrete"]["location"]
            route = _route(loc["symbolic"])
            ident = item["ident"]
            seen[(ident, file, route)] += 1
            det = item["determinations"]
            findings.append(
                build_finding(
                    check_id=f"zizmor.{ident}",
                    tool=TOOL,
                    rule_id=ident,
                    severity=_SEVERITY.get(str(det["severity"]).lower(), Severity.MEDIUM),
                    confidence=_CONFIDENCE.get(str(det["confidence"]).lower(), 0.5),
                    title=item["desc"],
                    message=loc["symbolic"].get("annotation") or item["desc"],
                    evidence=Evidence(
                        file=file,
                        start_line=concrete["start_point"]["row"] + 1,  # zizmor rows are 0-based
                        end_line=concrete["end_point"]["row"] + 1,
                        span=SyntaxSpan(
                            node_type="yaml_node",
                            start_byte=concrete["offset_span"]["start"],
                            end_byte=concrete["offset_span"]["end"],
                        ),
                        extraction_method="zizmor",
                    ),
                    node_ids=[f"{file}::{route}", f"#{seen[(ident, file, route)]}"],
                    fix_type=FixType.GUIDANCE,
                    category=CI_INJECTION if ident == "template-injection" else f"ci-{ident}",
                    attrs={"url": item.get("url"), "route": route},
                )
            )
    except (KeyError, TypeError, ValueError, StopIteration) as exc:
        raise ToolOutputError(f"unexpected zizmor output: {exc!r}") from exc
    scanned = sorted({rel_path(m, root) for m in _COMPLETED.findall(_ANSI.sub("", stderr))})
    return Parsed(findings, scanned, [])


def run_zizmor(
    binary: Path,
    version: str,
    target: Path,
    ci_files: list[str],
    work_dir: Path,
    timeout: float = 600.0,
) -> tuple[ToolRun, list[Finding]]:
    if not ci_files:
        return ToolRun(
            tool=TOOL, version=version, status=ToolStatus.NOTHING_TO_SCAN,
            detail="no GitHub Actions workflows or actions found",
        ), []  # fmt: skip
    work_dir.mkdir(parents=True, exist_ok=True)
    warnings = [
        f"repo contains {n}: ignored"
        for n in ("zizmor.yml", ".github/zizmor.yml")
        if (target / n).exists()
    ]
    cmd = [
        str(binary), "--offline",
        "--no-config", "--no-ignores",  # repo config and `# zizmor: ignore` comments cannot hide findings
        "--collect", "all",  # nor can .gitignore hide workflow files
        "--format", "json", "--no-exit-codes", "--no-progress", "--color", "never",
        "--cache-dir", str(work_dir / "zizmor-cache"),
        str(target),
    ]  # fmt: skip
    result = run(cmd, cwd=work_dir, timeout=timeout)
    if result.timed_out:
        return ToolRun(
            tool=TOOL, version=version, status=ToolStatus.TIMED_OUT,
            detail=f"no result after {timeout:.0f}s", duration_s=result.duration_s, warnings=warnings,
        ), []  # fmt: skip
    try:
        if result.returncode != 0:
            raise ToolOutputError(_ANSI.sub("", result.stderr).strip()[-400:])
        parsed = parse_zizmor(json.loads(result.stdout or "[]"), str(target), result.stderr)
    except (json.JSONDecodeError, ToolOutputError) as exc:
        return ToolRun(
            tool=TOOL, version=version, status=ToolStatus.FAILED,
            detail=f"exit {result.returncode}: {exc}", duration_s=result.duration_s, warnings=warnings,
        ), []  # fmt: skip
    return ToolRun(
        tool=TOOL, version=version, status=ToolStatus.OK, duration_s=result.duration_s,
        scanned_files=parsed.scanned_files, warnings=warnings,
    ), parsed.findings  # fmt: skip
