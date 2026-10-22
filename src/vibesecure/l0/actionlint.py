"""actionlint runner and output parser (GitHub Actions workflow correctness, plus untrusted-input
checks in inline scripts).

shellcheck and pyflakes integration is switched off: actionlint would otherwise run whatever
binaries of those names are on PATH, and results would differ between machines.
"""

import json
import os
from collections import defaultdict
from pathlib import Path
from typing import Any

from vibesecure.l0.common import Parsed, ToolOutputError, build_finding, rel_path
from vibesecure.l0.runner import run
from vibesecure.l0.types import ToolRun, ToolStatus
from vibesecure.l0.zizmor import CI_INJECTION
from vibesecure.schema.evidence import Evidence, SyntaxSpan
from vibesecure.schema.finding import Finding, FixType, Severity

TOOL = "actionlint"
_EXIT_OK = {0, 1}  # 0 = no problems, 1 = problems found; 2 and 3 are real failures
_UNTRUSTED = "potentially untrusted"


def parse_actionlint(items: list[dict[str, Any]], root: str, cwd: str) -> Parsed:
    findings: list[Finding] = []
    try:
        seen: dict[tuple[str, str], int] = defaultdict(int)
        for item in sorted(items, key=lambda i: (i["filepath"], i["line"], i["column"])):
            raw_path = item["filepath"]
            # actionlint prints paths relative to its working directory.
            full = raw_path if os.path.isabs(raw_path) else os.path.join(cwd, raw_path)
            file = rel_path(os.path.normpath(full), os.path.normpath(root))
            kind = item.get("kind") or "lint"
            injection = _UNTRUSTED in item["message"]
            seen[(kind, file)] += 1
            start_col = max(1, int(item["column"]))
            end_col = max(start_col, int(item.get("end_column") or start_col))
            findings.append(
                build_finding(
                    check_id=f"actionlint.{kind}",
                    tool=TOOL,
                    rule_id=kind,
                    severity=Severity.HIGH if injection else Severity.LOW,
                    confidence=0.8 if injection else 0.6,
                    title="untrusted input in an inline script" if injection else f"workflow {kind} error",
                    message=item["message"],
                    evidence=Evidence(
                        file=file,
                        start_line=item["line"],
                        end_line=item["line"],
                        span=SyntaxSpan(node_type="text_range", start_col=start_col, end_col=end_col),
                        extraction_method="actionlint",
                    ),
                    node_ids=[f"{file}::{kind}", f"#{seen[(kind, file)]}"],
                    fix_type=FixType.GUIDANCE,
                    category=CI_INJECTION if injection else f"ci-{kind}",
                )
            )
    except (KeyError, TypeError, ValueError) as exc:
        raise ToolOutputError(f"unexpected actionlint output: {exc!r}") from exc
    return Parsed(findings, [], [])


def run_actionlint(
    binary: Path,
    version: str,
    target: Path,
    workflow_files: list[str],
    work_dir: Path,
    timeout: float = 300.0,
) -> tuple[ToolRun, list[Finding]]:
    if not workflow_files:
        return ToolRun(
            tool=TOOL, version=version, status=ToolStatus.NOTHING_TO_SCAN,
            detail="no GitHub Actions workflows found",
        ), []  # fmt: skip
    work_dir.mkdir(parents=True, exist_ok=True)
    config = work_dir / "actionlint.yaml"
    config.write_text("", encoding="utf-8")  # our config: the repo's .github/actionlint.yaml is not used
    warnings = [
        f"repo contains {n}: ignored"
        for n in (".github/actionlint.yaml", ".github/actionlint.yml")
        if (target / n).exists()
    ]
    cmd = [
        str(binary), "-no-color", "-shellcheck=", "-pyflakes=",
        "-config-file", str(config),
        "-format", "{{json .}}",
        *[str(target / f) for f in workflow_files],
    ]  # fmt: skip
    result = run(cmd, cwd=work_dir, timeout=timeout)
    if result.timed_out:
        return ToolRun(
            tool=TOOL, version=version, status=ToolStatus.TIMED_OUT,
            detail=f"no result after {timeout:.0f}s", duration_s=result.duration_s, warnings=warnings,
        ), []  # fmt: skip
    try:
        if result.returncode not in _EXIT_OK:
            raise ToolOutputError(result.stderr.strip()[-400:])
        parsed = parse_actionlint(json.loads(result.stdout or "[]"), str(target), str(work_dir))
    except (json.JSONDecodeError, ToolOutputError) as exc:
        return ToolRun(
            tool=TOOL, version=version, status=ToolStatus.FAILED,
            detail=f"exit {result.returncode}: {exc}", duration_s=result.duration_s, warnings=warnings,
        ), []  # fmt: skip
    return ToolRun(
        tool=TOOL, version=version, status=ToolStatus.OK, duration_s=result.duration_s,
        scanned_files=sorted(workflow_files), warnings=warnings,
    ), parsed.findings  # fmt: skip
