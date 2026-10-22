"""Gitleaks runner and output parser (secrets in the working tree and in git history).

Secrets are never stored: Gitleaks runs with --redact, so its own report holds no secret value.
"""

import json
import re
from collections import defaultdict
from pathlib import Path
from typing import Any

from vibesecure.l0.common import (
    CONFIDENCE_SECRET,
    Parsed,
    ToolOutputError,
    build_finding,
    rel_path,
)
from vibesecure.l0.runner import RunResult, run
from vibesecure.l0.types import ToolRun, ToolStatus
from vibesecure.schema.evidence import Evidence, SyntaxSpan
from vibesecure.schema.finding import Finding, FixType, Severity

TOOL = "gitleaks"
DEFAULT_COMMIT_CAP = 5000

_COMMITS_SCANNED = re.compile(r"(\d+) commits? scanned")
_ANSI = re.compile(r"\x1b\[[0-9;]*m")

# A repo-supplied config or ignore file can hide findings, so we pass our own config and ignore
# dir. These names are reported as warnings when present, because the repo tried to influence us.
_REPO_CONTROLS = (".gitleaks.toml", ".gitleaksignore")

# Our config: the built-in rules, with nothing the repo says able to change them.
_CONFIG = 'title = "vibesecure"\n\n[extend]\nuseDefault = true\n'


def parse_gitleaks(items: list[dict[str, Any]], root: str, in_history: bool) -> Parsed:
    findings: list[Finding] = []
    try:
        seen: dict[tuple[str, str], int] = defaultdict(int)
        for item in sorted(
            items, key=lambda i: (i["File"], i["RuleID"], i["StartLine"], i.get("Commit", ""))
        ):
            rule = item["RuleID"]
            file = rel_path(item["File"], root)
            seen[(rule, file)] += 1
            commit = item.get("Commit") or None
            findings.append(
                build_finding(
                    check_id=f"gitleaks.{rule}",
                    tool=TOOL,
                    rule_id=rule,
                    severity=Severity.HIGH,
                    confidence=CONFIDENCE_SECRET,
                    title=item["Description"].split(",")[0].rstrip("."),
                    message=item["Description"],
                    evidence=Evidence(
                        file=file,
                        start_line=item["StartLine"],
                        end_line=item["EndLine"],
                        span=SyntaxSpan(
                            node_type="text_range",
                            start_col=item["StartColumn"],
                            end_col=item["EndColumn"],
                        ),
                        extraction_method="gitleaks:history" if in_history else "gitleaks:tree",
                    ),
                    node_ids=[f"{file}::secret:{rule}", f"#{seen[(rule, file)]}"],
                    fix_type=FixType.GUIDANCE,
                    category="secrets",
                    cwe=["CWE-798"],
                    attrs={
                        "commit": commit,
                        "in_history": in_history,
                        "in_working_tree": not in_history,
                        "entropy": item.get("Entropy"),
                    },
                )
            )
    except (KeyError, TypeError, ValueError) as exc:
        raise ToolOutputError(f"unexpected gitleaks output: {exc!r}") from exc
    return Parsed(findings, [], [])


def _scan(
    binary: Path,
    mode: str,
    target: Path,
    work_dir: Path,
    timeout: float,
    commit_cap: int,
) -> tuple[RunResult, list[dict[str, Any]] | None]:
    ignore_dir = work_dir / "gitleaks-ignore"
    ignore_dir.mkdir(parents=True, exist_ok=True)
    config = work_dir / "gitleaks.toml"
    config.write_text(_CONFIG, encoding="utf-8")
    report = work_dir / f"gitleaks-{mode}.json"
    report.unlink(missing_ok=True)
    cmd = [
        str(binary), mode, "--no-banner", "--redact",
        "--exit-code", "0",  # findings are not an error: any non-zero exit is a real failure
        "--config", str(config),
        "--gitleaks-ignore-path", str(ignore_dir),
        "--ignore-gitleaks-allow",
        "--report-format", "json", "--report-path", str(report),
    ]  # fmt: skip
    if mode == "git":
        # No textconv or external diff drivers: those run commands named in the repo's own config.
        cmd.append(f"--log-opts=--max-count={commit_cap} --no-textconv --no-ext-diff")
    cmd.append(str(target))
    result = run(cmd, cwd=work_dir, timeout=timeout)
    if result.timed_out or result.returncode != 0 or not report.exists():
        return result, None
    return result, json.loads(report.read_text(encoding="utf-8") or "[]")


def run_gitleaks(
    binary: Path,
    version: str,
    target: Path,
    work_dir: Path,
    timeout: float = 600.0,
    commit_cap: int = DEFAULT_COMMIT_CAP,
) -> tuple[ToolRun, list[Finding]]:
    work_dir.mkdir(parents=True, exist_ok=True)
    findings: list[Finding] = []
    warnings = [f"repo contains {n}: ignored" for n in _REPO_CONTROLS if (target / n).exists()]
    duration = 0.0
    truncated = False
    failures: list[str] = []
    timed_out = False

    modes = ["dir"] + (["git"] if (target / ".git").exists() else [])
    for mode in modes:
        try:
            result, items = _scan(binary, mode, target, work_dir, timeout, commit_cap)
            duration += result.duration_s
            if result.timed_out:
                timed_out = True
                failures.append(f"{mode} scan timed out after {timeout:.0f}s")
                continue
            if items is None:
                tail = _ANSI.sub("", result.stderr).strip()[-300:]
                failures.append(f"{mode} scan failed (exit {result.returncode}): {tail}")
                continue
            findings += parse_gitleaks(items, str(target), in_history=mode == "git").findings
            if mode == "git":
                m = _COMMITS_SCANNED.search(_ANSI.sub("", result.stderr))
                truncated = m is not None and int(m.group(1)) >= commit_cap
        except (json.JSONDecodeError, ToolOutputError) as exc:
            failures.append(f"{mode} scan output unreadable: {exc}")

    if truncated:
        warnings.append(f"git history cut at {commit_cap} commits; older commits were not scanned")
    if failures:
        status = ToolStatus.TIMED_OUT if timed_out and len(failures) == 1 else ToolStatus.FAILED
        return ToolRun(
            tool=TOOL, version=version, status=status, detail="; ".join(failures),
            duration_s=duration, warnings=warnings, truncated=truncated,
        ), findings  # fmt: skip
    return ToolRun(
        tool=TOOL, version=version, status=ToolStatus.OK, duration_s=duration,
        warnings=warnings, truncated=truncated,
    ), findings  # fmt: skip
