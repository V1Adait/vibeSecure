"""Opengrep runner and output parser (SAST and intraprocedural taint, with our own rule pack)."""

import json
import re
from collections import defaultdict
from pathlib import Path
from typing import Any

from vibesecure.l0.common import (
    CONFIDENCE_PATTERN,
    CONFIDENCE_TAINT,
    Parsed,
    ToolOutputError,
    build_finding,
    rel_path,
)
from vibesecure.l0.runner import run
from vibesecure.l0.types import ToolRun, ToolStatus
from vibesecure.schema.evidence import Evidence, SyntaxSpan
from vibesecure.schema.finding import Finding, FixType, Severity

TOOL = "opengrep"

# Opengrep prefixes every check_id with the config path ("C.Users.x.rules.python.vibesecure.py.foo").
_OUR_RULE_ID = re.compile(r"(vibesecure\.[A-Za-z0-9_.-]+)$")

_SEVERITY = {
    "ERROR": Severity.HIGH,
    "WARNING": Severity.MEDIUM,
    "INFO": Severity.LOW,
    "CRITICAL": Severity.CRITICAL,
    "HIGH": Severity.HIGH,
    "MEDIUM": Severity.MEDIUM,
    "LOW": Severity.LOW,
}


def own_rule_id(check_id: str) -> str:
    match = _OUR_RULE_ID.search(check_id)
    return match.group(1) if match else check_id


def _cwe(metadata: dict[str, Any]) -> list[str]:
    cwe = metadata.get("cwe", [])
    values = [cwe] if isinstance(cwe, str) else list(cwe)
    return [str(v).split(":")[0].strip() for v in values]


def _warnings(errors: list[Any], root: str) -> list[str]:
    """One short line per (kind, file) Opengrep could not fully handle.

    Observed shape (on a Python 3.14 codebase): each error is a dict whose "type" is itself a
    two-item list, ["PartialParsing", [<span with path/start/end>, ...]].
    """
    by_file: dict[tuple[str, str], int] = defaultdict(int)
    for e in errors:
        kind, spans, fallback_path = "error", [], ""
        if isinstance(e, dict):
            fallback_path = str(e.get("path", ""))
            kind_field = e.get("type")
            if isinstance(kind_field, list) and kind_field:
                kind = str(kind_field[0])
                if len(kind_field) > 1 and isinstance(kind_field[1], list):
                    spans = [sp for sp in kind_field[1] if isinstance(sp, dict)]
            elif kind_field:
                kind = str(kind_field)
        paths = {rel_path(str(sp.get("path", "")), root) for sp in spans} or {
            rel_path(fallback_path, root)
        }
        for path in paths:
            by_file[(kind, path)] += max(1, sum(rel_path(str(sp.get("path", "")), root) == path for sp in spans))
    return [
        f"{kind}: {path} ({n} unparsed span(s); rules may miss code there)"
        for (kind, path), n in sorted(by_file.items())
    ]


def parse_opengrep(raw: dict[str, Any], root: str) -> Parsed:
    try:
        results = raw["results"]
        scanned = [rel_path(p, root) for p in raw["paths"]["scanned"]]
        warnings = _warnings(raw.get("errors", []), root)
        findings: list[Finding] = []
        seen: dict[tuple[str, str, str], int] = defaultdict(int)
        for r in sorted(results, key=lambda r: (r["path"], r["start"]["offset"])):
            extra = r["extra"]
            metadata = extra.get("metadata", {})
            rule_id = own_rule_id(r["check_id"])
            file = rel_path(r["path"], root)
            contexts = extra.get("enclosing_context") or []
            symbol = ".".join(c["name"] for c in contexts if c.get("name")) or "<module>"
            # The same rule can fire twice in one function. The ordinal counts findings, not lines,
            # so adding code above a finding does not change its id.
            key = (rule_id, file, symbol)
            seen[key] += 1
            node_ids = [f"{file}::{symbol}", f"#{seen[key]}"]
            tainted = bool(extra.get("dataflow_trace"))
            findings.append(
                build_finding(
                    check_id=rule_id,
                    tool=TOOL,
                    rule_id=rule_id,
                    severity=_SEVERITY[extra["severity"].upper()],
                    confidence=CONFIDENCE_TAINT if tainted else CONFIDENCE_PATTERN,
                    title=rule_id.split(".", 1)[-1],
                    message=extra["message"],
                    evidence=Evidence(
                        file=file,
                        start_line=r["start"]["line"],
                        end_line=r["end"]["line"],
                        span=SyntaxSpan(
                            node_type="match_range",
                            start_byte=r["start"]["offset"],
                            end_byte=r["end"]["offset"],
                        ),
                        extraction_method="opengrep:taint" if tainted else "opengrep:pattern",
                    ),
                    node_ids=node_ids,
                    fix_type=FixType(metadata.get("fix_type", "guidance")),
                    category=metadata.get("category"),
                    cwe=_cwe(metadata),
                    attrs={"dataflow": tainted},
                )
            )
    except (KeyError, TypeError, ValueError) as exc:
        raise ToolOutputError(f"unexpected opengrep output: {exc!r}") from exc
    return Parsed(findings, scanned, warnings)


def run_opengrep(
    binary: Path,
    version: str,
    target: Path,
    rules_dir: Path,
    work_dir: Path,
    timeout: float = 900.0,
) -> tuple[ToolRun, list[Finding]]:
    work_dir.mkdir(parents=True, exist_ok=True)
    cmd = [
        str(binary),
        "scan",
        # --experimental is required for --output-enclosing-context (the function name used for
        # stable node ids). Remove both if a later Opengrep drops them.
        "--experimental",
        "--output-enclosing-context",
        "--config", str(rules_dir),  # only our own rules: never `--config auto` (registry rules)
        "--json",
        "--quiet",
        "--disable-version-check",
        "--disable-nosem",  # a hostile repo must not suppress findings with `# nosem` comments
        # Nor choose what gets scanned. Marked [INTERNAL] by Opengrep, so it may disappear: if a
        # later version drops it, the hostile-repo integration test fails and must be revisited.
        "--x-ignore-semgrepignore-files",
        "--taint-intrafile",
        str(target),
    ]  # fmt: skip
    result = run(cmd, cwd=work_dir, timeout=timeout)
    if result.timed_out:
        return ToolRun(
            tool=TOOL, version=version, status=ToolStatus.TIMED_OUT,
            detail=f"no result after {timeout:.0f}s", duration_s=result.duration_s,
        ), []  # fmt: skip
    try:
        raw = json.loads(result.stdout)
        parsed = parse_opengrep(raw, str(target))
    except (json.JSONDecodeError, ToolOutputError) as exc:
        tail = (result.stderr or result.stdout).strip()[-400:]
        return ToolRun(
            tool=TOOL, version=version, status=ToolStatus.FAILED,
            detail=f"exit {result.returncode}: {exc}; {tail}", duration_s=result.duration_s,
        ), []  # fmt: skip
    return ToolRun(
        tool=TOOL, version=version, status=ToolStatus.OK, duration_s=result.duration_s,
        scanned_files=parsed.scanned_files, warnings=parsed.warnings,
    ), parsed.findings  # fmt: skip
