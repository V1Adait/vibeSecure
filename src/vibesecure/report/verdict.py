"""One verdict for a scan: code scanners (L0) and checks over the repo map (L2) together.

It never says "clean". Findings win; with none, a scan where a scanner or a check did not run is
INCOMPLETE; only when everything ran is it "no issues found in what was analysed", with the files
that were not analysed named by count.
"""

from collections import Counter
from collections.abc import Sequence
from dataclasses import dataclass, field

from vibesecure.l0.scan import L0Result
from vibesecure.l0.scope import hidden_note
from vibesecure.l0.types import RAN
from vibesecure.l2.engine import L2Result
from vibesecure.schema.finding import Finding, Severity

ISSUES_FOUND, INCOMPLETE, NO_ISSUES = "issues_found", "incomplete", "no_issues_found"
ORDER = (Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO)


@dataclass(frozen=True)
class ScanVerdict:
    status: str  # issues_found, incomplete or no_issues_found
    text: str
    counts: dict[str, int] = field(default_factory=dict)  # severity -> findings (code scanners and checks)
    did_not_run: list[str] = field(default_factory=list)
    disputed: int = 0  # findings whose scanners differ by two levels or more; counted in `counts` at the highest rating


def combined_verdict(l0: L0Result, l2: L2Result, l1_findings: Sequence[Finding] = (), l1_not_run: Sequence[str] = (), pending: int = 0,
                     hidden: Sequence[Finding] = (), open_paths: int = 0) -> ScanVerdict:
    """`l1_findings` and `l1_not_run`: findings and checks of the repo-map stage itself (the
    registry existence check). `pending`: judgements nobody has given (your coding agent
    has not answered them yet): work was left unreviewed, so a scan without findings is incomplete. `hidden`: findings about the
    docs site and dev-only packages (l0/scope.py): not in the counts, named in the text. `open_paths`: high, critical and
    unrated way-in -> operation paths nobody has reviewed or ruled out (l2/paths.py): with any, the scan cannot say NO
    ISSUES FOUND (coverage decision 1)."""
    findings = [*l0.project_findings, *l1_findings, *l2.findings]
    counts = Counter(f.severity for f in findings)
    by_severity = {s.value: counts[s] for s in ORDER if counts[s]}
    disputed = sum(bool(f.attrs.get("disputed")) for f in findings)
    did_not_run = [f"{r.tool} (code scanner)" for r in l0.runs if r.status not in RAN]
    did_not_run += [f"{r.check_id} (check: {r.not_run})" for r in l2.not_run]
    did_not_run += list(l1_not_run)
    if findings:
        parts = ", ".join(f"{n} {sev}" for sev, n in by_severity.items())
        text = f"ISSUES FOUND: {parts} ({len(l2.findings)} from checks over the repo map, {len(l0.project_findings)} from code scanners"
        text += f", {len(l1_findings)} from the package registry check)" if l1_findings else ")"
        if did_not_run:
            text += f"; partial, {len(did_not_run)} scanner(s) or check(s) did not run"
        if pending:
            text += f"; {pending} item(s) are unreviewed"
        if open_paths:
            text += f"; {open_paths} high, critical or unrated path(s) not yet reviewed"
        if disputed:
            text += f"; {disputed} disputed (scanners rate them two or more levels apart, counted at the highest)"
        if hidden:
            text += f"; {hidden_note(hidden)}"
        return ScanVerdict(ISSUES_FOUND, text, by_severity, did_not_run, disputed)
    if (pending or open_paths) and not did_not_run:
        left = [f"{pending} item(s) are unreviewed"] if pending else []
        left += [f"{open_paths} high, critical or unrated path(s) from a way in to a dangerous operation are not yet reviewed"] if open_paths else []
        return ScanVerdict(INCOMPLETE, f"INCOMPLETE: no issues found in what ran, but {' and '.join(left)} (your coding agent can review them)", by_severity, did_not_run)
    if did_not_run:
        names = ", ".join(d.split(" (")[0] for d in did_not_run[:4]) + (" and more" if len(did_not_run) > 4 else "")
        return ScanVerdict(INCOMPLETE, f"INCOMPLETE: no issues found in what ran, but {names} did not run", by_severity, did_not_run)
    gaps = len(l0.coverage.gap_files)
    text = "NO ISSUES FOUND in what was analysed" + (f"; {gaps} file(s) were not analysed" if gaps else "") + (f"; {hidden_note(hidden)}" if hidden else "")
    return ScanVerdict(NO_ISSUES, text, by_severity, did_not_run)
