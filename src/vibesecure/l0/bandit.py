"""Bandit runner and output parser (Python security checks).

Bandit is a Python package (a runtime dependency, not a downloaded binary). It runs as a separate
process, with our interpreter in isolated mode (-I), and parses code with Python's ast: it never
imports or runs the code it reads.

The scanned repo is hostile, and Bandit would otherwise take orders from it. Without an explicit
--ini it reads a `.bandit` file found in the target, which can skip checks and exclude files (a
probe hid every finding that way), and it honours `# nosec` comments. So it always gets our own
ini file and --ignore-nosec.

Bandit reports lines, not functions. For a stable id that does not move when lines are added, the
enclosing function is found with ast (read only), as Opengrep's enclosing context is.
"""

import ast
import json
import sys
from collections import defaultdict
from importlib.metadata import PackageNotFoundError, version
from pathlib import Path
from typing import Any

from vibesecure.l0.common import Parsed, ToolOutputError, build_finding, line_span, rel_path
from vibesecure.l0.coverage import VENDORED_DIRS
from vibesecure.l0.runner import run
from vibesecure.l0.types import ToolRun, ToolStatus
from vibesecure.schema.evidence import Evidence, SyntaxSpan
from vibesecure.schema.finding import Finding, FixType, Severity

TOOL = "bandit"
# B101 (assert_used) flags every `assert`, nearly all of them in tests: a code-quality note, not a
# security finding, and on a real repo it buries the rest. B311 (the `random` module) fires on every
# use of random numbers, almost none of them security tokens (decided 2026-10-28, D16).
SKIPPED_CHECKS = ("B101", "B311")
# Bandit's own default excludes, plus third-party and generated directories (reported as vendored).
EXCLUDES = (".svn", "CVS", ".bzr", ".hg", ".git", ".tox", ".eggs", "*.egg", *sorted(VENDORED_DIRS))

_SEVERITY = {"HIGH": Severity.HIGH, "MEDIUM": Severity.MEDIUM, "LOW": Severity.LOW}
_CONFIDENCE = {"HIGH": 0.8, "MEDIUM": 0.6, "LOW": 0.4}
# Categories shared with other tools, so the normaliser merges two tools' reports of one line.
_CATEGORY = {89: "injection", 78: "injection", 94: "injection", 798: "secrets", 259: "secrets"}


def bandit_version() -> str:
    try:
        return version("bandit")
    except PackageNotFoundError:
        return "unknown"


def _scopes(path: str) -> tuple[tuple[int, int, str], ...]:
    """(first line, last line, qualified name) of every function and class in a file."""
    try:
        tree = ast.parse(Path(path).read_bytes())
    except (OSError, SyntaxError, ValueError, RecursionError, MemoryError):
        return ()
    found: list[tuple[int, int, str]] = []

    def walk(node: ast.AST, prefix: str) -> None:
        for child in ast.iter_child_nodes(node):
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                name = f"{prefix}{child.name}"
                found.append((child.lineno, child.end_lineno or child.lineno, name))
                walk(child, f"{name}.")
            else:
                walk(child, prefix)

    try:
        walk(tree, "")
    except RecursionError:
        return ()
    return tuple(found)


def enclosing(root: Path, file: str, line: int, scopes: dict[str, tuple[tuple[int, int, str], ...]]) -> str:
    """The innermost function or class around `line`, or "<module>". `scopes` caches each file for one parse."""
    if file not in scopes:
        scopes[file] = _scopes(str(root / file))
    inside = [s for s in scopes[file] if s[0] <= line <= s[1]]
    return max(inside, key=lambda s: s[0])[2] if inside else "<module>"


def _span(root: Path, file: str, r: dict[str, Any]) -> SyntaxSpan:
    """The exact bytes of the flagged expression. ast columns are UTF-8 byte offsets."""
    lines = [int(x) for x in r.get("line_range") or [r["line_number"]]]
    start_line, end_line = int(r["line_number"]), max(lines)
    start_col, end_col = r.get("col_offset"), r.get("end_col_offset")
    try:
        data = (root / file).read_bytes()
    except OSError:
        return line_span(root, file, start_line, end_line)
    starts = [0] + [i + 1 for i, b in enumerate(data) if b == 0x0A]
    if isinstance(start_col, int) and isinstance(end_col, int) and 1 <= start_line <= end_line <= len(starts):
        start, end = starts[start_line - 1] + start_col, starts[end_line - 1] + end_col
        if 0 <= start <= end <= len(data):
            return SyntaxSpan(node_type="ast_node", start_byte=start, end_byte=end)
    return line_span(root, file, start_line, end_line)


def parse_bandit(raw: dict[str, Any], root: Path) -> Parsed:
    base = str(root)
    try:
        scanned = sorted(rel_path(k, base) for k in raw["metrics"] if k != "_totals")
        warnings = sorted(f"{e.get('reason', 'error')}: {rel_path(str(e.get('filename', '')), base)}" for e in raw.get("errors", []))
        findings: list[Finding] = []
        seen: dict[tuple[str, str, str], int] = defaultdict(int)
        scopes: dict[str, tuple[tuple[int, int, str], ...]] = {}
        results = sorted(raw["results"], key=lambda r: (rel_path(r["filename"], base), r["line_number"], r.get("col_offset") or 0, r["test_id"]))
        for r in results:
            file = rel_path(r["filename"], base)
            test_id = str(r["test_id"])
            symbol = enclosing(root, file, int(r["line_number"]), scopes)
            key = (test_id, file, symbol)
            seen[key] += 1  # counts findings in the function, not lines: adding code above keeps the id
            cwe_id = (r.get("issue_cwe") or {}).get("id")
            findings.append(build_finding(
                check_id=f"bandit.{test_id}", tool=TOOL, rule_id=test_id,
                severity=_SEVERITY.get(str(r["issue_severity"]).upper(), Severity.LOW),
                confidence=_CONFIDENCE.get(str(r["issue_confidence"]).upper(), 0.4),
                title=str(r["issue_text"]), message=f"{r['issue_text']} ({test_id} {r['test_name']}; {r.get('more_info', '')})",
                evidence=Evidence(file=file, start_line=int(r["line_number"]), end_line=max(int(x) for x in r.get("line_range") or [r["line_number"]]),
                                  span=_span(root, file, r), extraction_method="bandit:ast"),
                node_ids=[f"{file}::{symbol}", f"#{seen[key]}"], fix_type=FixType.GUIDANCE,
                category=_CATEGORY.get(cwe_id) if isinstance(cwe_id, int) else None,
                cwe=[f"CWE-{cwe_id}"] if cwe_id else [], attrs={"bandit_confidence": str(r["issue_confidence"]).lower()},
            ))  # fmt: skip
    except (KeyError, TypeError, ValueError) as exc:
        raise ToolOutputError(f"unexpected bandit output: {exc!r}") from exc
    return Parsed(findings, scanned, warnings)


def run_bandit(version_: str, target: Path, python_files: list[str], work_dir: Path, timeout: float = 900.0) -> tuple[ToolRun, list[Finding]]:
    if not python_files:
        return ToolRun(tool=TOOL, version=version_, status=ToolStatus.NOTHING_TO_SCAN, detail="no Python files found"), []
    work_dir.mkdir(parents=True, exist_ok=True)
    ini, out = work_dir / "bandit.ini", work_dir / "bandit.json"
    ini.write_text(f"[bandit]\nskips: {','.join(SKIPPED_CHECKS)}\n", encoding="utf-8")
    out.unlink(missing_ok=True)
    cmd = [
        sys.executable, "-I", "-m", "bandit", "-r", str(target),
        "--ini", str(ini),  # our settings only: never a .bandit file from the repo
        "--ignore-nosec",  # a hostile repo must not suppress findings with `# nosec`
        "-x", ",".join(f"*/{d}/*" if "*" not in d else d for d in EXCLUDES),
        "-f", "json", "-o", str(out), "-q",
    ]  # fmt: skip
    result = run(cmd, cwd=work_dir, timeout=timeout)
    if result.timed_out:
        return ToolRun(tool=TOOL, version=version_, status=ToolStatus.TIMED_OUT, detail=f"no result after {timeout:.0f}s", duration_s=result.duration_s), []
    try:
        parsed = parse_bandit(json.loads(out.read_text(encoding="utf-8")), target)
    except (OSError, json.JSONDecodeError, ToolOutputError) as exc:
        tail = (result.stderr or result.stdout).strip()[-400:]
        return ToolRun(tool=TOOL, version=version_, status=ToolStatus.FAILED, detail=f"exit {result.returncode}: {exc}; {tail}", duration_s=result.duration_s), []
    return ToolRun(tool=TOOL, version=version_, status=ToolStatus.OK, duration_s=result.duration_s, scanned_files=parsed.scanned_files,
                   warnings=parsed.warnings), parsed.findings  # fmt: skip
