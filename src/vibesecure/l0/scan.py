"""Run the whole L0 layer: every tool on every repo, whatever its language or framework."""

import time
from collections.abc import Callable, Collection
from concurrent.futures import ThreadPoolExecutor
from contextlib import nullcontext
from pathlib import Path

from vibesecure.l0.binaries import (
    BinaryError,
    ChecksumMismatch,
    DownloadFailed,
    Fetcher,
    UnsupportedPlatform,
    download,
    ensure_binary,
    load_pins,
)
from vibesecure.l0.actionlint import run_actionlint
from vibesecure.l0.bandit import bandit_version, run_bandit
from vibesecure.l0.coverage import CoverageReport, build_coverage, classify, list_files, package_bin_files
from vibesecure.l0.dependencies import DependencyFact, run_trivy_sbom
from vibesecure.l0.gitleaks import run_gitleaks
from vibesecure.l0.grype import run_grype
from vibesecure.l0.normaliser import normalise
from vibesecure.l0.opengrep import run_opengrep
from vibesecure.l0.osv_scanner import run_osv_scanner
from vibesecure.l0.trivy import run_trivy
from vibesecure.l0.zizmor import run_zizmor
from vibesecure.l0.runner import low_priority
from vibesecure.l0.types import RAN, ToolRun, ToolStatus
from pydantic import Field

from vibesecure.schema.evidence import Frozen
from vibesecure.schema.finding import Finding

TOOLS = ("opengrep", "bandit", "gitleaks", "osv-scanner", "trivy", "zizmor", "actionlint")
# Not run by default (decided 2026-11-10): on the benchmark repos every Grype finding was also an OSV-Scanner finding,
# and its database is most of a first scan's download (3.2 GB). Still runs when named in `only`.
OPTIONAL_TOOLS = ("grype",)
_ORDER = ("opengrep", "bandit", "gitleaks", "osv-scanner", "grype", "trivy", "zizmor", "actionlint")  # report order
# Scanners shipped as Python dependencies of vibesecure: nothing to download or verify at run time.
PACKAGED = {"bandit": bandit_version}


class L0Result(Frozen):
    findings: list[Finding]
    runs: list[ToolRun]
    coverage: CoverageReport
    dependencies: list[DependencyFact] = []  # the locked dependency tree (Trivy), for L1
    dependency_note: str = ""  # why there is no dependency tree, when there is none
    raw: list[Finding] = Field(default_factory=list, exclude=True)  # before normalising: lets `combine` normalise two parts together

    @property
    def complete(self) -> bool:
        return all(r.status in RAN for r in self.runs)

    @property
    def project_findings(self) -> list[Finding]:
        return [f for f in self.findings if not f.attrs.get("vendored") and not f.attrs.get("scope")]

    @property
    def vendored_findings(self) -> list[Finding]:
        return [f for f in self.findings if f.attrs.get("vendored")]

    @property
    def scoped_findings(self) -> list[Finding]:
        """Findings about the docs site or dev-only packages (l0/scope.py): kept in full, left out of the headline."""
        return [f for f in self.findings if f.attrs.get("scope") and not f.attrs.get("vendored")]

    def verdict(self) -> str:
        """One line. It never says "clean": absence of findings is not proof of absence of bugs."""
        failed = [r.tool for r in self.runs if r.status not in RAN]
        if failed:
            return f"INCOMPLETE: {', '.join(failed)} did not run, so results are partial"
        if self.project_findings:
            extra = f" (+{len(self.vendored_findings)} in vendored dirs)" if self.vendored_findings else ""
            return f"ISSUES FOUND: {len(self.project_findings)}{extra}"
        extra = f" (+{len(self.vendored_findings)} in vendored dirs)" if self.vendored_findings else ""
        gaps = len(self.coverage.gap_files)
        if gaps:
            return f"NO FINDINGS in what was analysed{extra}; {gaps} file(s) were not analysed"
        return f"NO FINDINGS{extra}"


def default_rules_dir() -> Path:
    # Our Opengrep rule pack ships inside the package (decided 2026-10-28), so `uvx` installs have it.
    return Path(__file__).resolve().parent.parent / "rules"


def _status_for(exc: BinaryError) -> ToolStatus:
    if isinstance(exc, ChecksumMismatch):
        return ToolStatus.CHECKSUM_MISMATCH
    if isinstance(exc, UnsupportedPlatform):
        return ToolStatus.UNSUPPORTED
    if isinstance(exc, DownloadFailed):
        return ToolStatus.DOWNLOAD_FAILED
    return ToolStatus.FAILED


def _mark_vendored(finding: Finding, kept: frozenset[str] = frozenset()) -> Finding:
    """Findings inside node_modules, .venv, dist and similar are kept but flagged, not dropped."""
    if classify(finding.evidence.file, kept)[0] != "vendored":
        return finding
    return finding.model_copy(update={"attrs": {**finding.attrs, "vendored": True}})


def run_l0(
    target: Path,
    work_dir: Path,
    cache_dir: Path,
    rules_dir: Path | None = None,
    fetch: Fetcher = download,
    timeout: float = 900.0,
    only: Collection[str] | None = None,
    background: bool = False,  # these scanners run beside the map: start them at a lower priority than it
) -> L0Result:
    """Run the scanners side by side. `only`: run just these tools (the scan runs Gitleaks first, alone, because the
    map needs its findings to redact secrets, and the rest in the background; `combine` joins the two results)."""
    target = target.resolve()
    rules_dir = rules_dir or default_rules_dir()
    pins = load_pins()
    files = list_files(target)
    kept = package_bin_files(target, files)
    ci_files = [f for f in files if classify(f)[0] == "ci"]
    workflows = [f for f in ci_files if f.startswith(".github/workflows/")]
    python_files = [f for f in files if classify(f) == ("code", "python")]
    runners: dict[str, Callable[[Path, str], tuple[ToolRun, list[Finding]]]] = {
        "opengrep": lambda b, v: run_opengrep(b, v, target, rules_dir, work_dir, timeout),
        "bandit": lambda b, v: run_bandit(v, target, python_files, work_dir / "bandit", timeout),
        "gitleaks": lambda b, v: run_gitleaks(b, v, target, work_dir, timeout),
        "osv-scanner": lambda b, v: run_osv_scanner(b, v, target, work_dir, timeout),
        "grype": lambda b, v: run_grype(b, v, target, work_dir, cache_dir, timeout),
        "trivy": lambda b, v: run_trivy(b, v, target, work_dir, cache_dir, timeout),
        "zizmor": lambda b, v: run_zizmor(b, v, target, ci_files, work_dir, timeout),
        "actionlint": lambda b, v: run_actionlint(b, v, target, workflows, work_dir, timeout),
    }
    def one(tool: str) -> tuple[ToolRun, list[Finding]]:
        started = time.monotonic()
        setup = 0.0
        try:
            with low_priority() if background else nullcontext():
                if tool in PACKAGED:
                    run, found = runners[tool](Path(), PACKAGED[tool]())
                else:
                    binary = ensure_binary(tool, cache_dir, fetch=fetch, pins=pins)
                    setup = time.monotonic() - started  # a download the first time, nothing after
                    run, found = runners[tool](binary, pins[tool].version)
        except BinaryError as exc:
            run, found = ToolRun(tool=tool, status=_status_for(exc), detail=str(exc)), []
        except Exception as exc:  # noqa: BLE001 - one broken tool must never hide the others' results
            run, found = ToolRun(tool=tool, status=ToolStatus.FAILED, detail=repr(exc)), []
        if run.duration_s == 0.0:
            run = run.model_copy(update={"duration_s": time.monotonic() - started - setup})
        return run.model_copy(update={"setup_s": setup}), found

    # The tools are independent and write distinct files in work_dir, so they run side by side.
    # Results are collected in TOOLS order so output stays deterministic.
    tools = [t for t in _ORDER if (t in TOOLS if only is None else t in only)]
    with ThreadPoolExecutor(max_workers=max(1, len(tools))) as pool:
        outcomes = list(pool.map(one, tools))
    runs = [run for run, _ in outcomes]
    raw = [f for _, found in outcomes for f in found]
    # The dependency tree comes from one more Trivy run, after the others so the binary is in place.
    deps: list[DependencyFact] = []
    note = "trivy did not run, so the dependency tree was not read"
    if next((r for r in runs if r.tool == "trivy"), None) is not None and next(r for r in runs if r.tool == "trivy").status in RAN:
        try:
            with low_priority() if background else nullcontext():
                deps, note = run_trivy_sbom(ensure_binary("trivy", cache_dir, fetch=fetch, pins=pins), target, work_dir / "trivy-sbom", cache_dir, timeout)
        except (BinaryError, OSError) as exc:
            note = f"the dependency tree was not read: {exc}"

    if "trivy" not in tools:
        note = ""  # not asked for in this part of the run: `combine` takes the note from the part that ran Trivy
    return L0Result(
        findings=[_mark_vendored(f, kept) for f in normalise(raw)],
        runs=runs,
        coverage=build_coverage(files, runs, kept),
        dependencies=deps,
        dependency_note=note,
        raw=raw,
    )


def combine(target: Path, first: L0Result, second: L0Result) -> L0Result:
    """One result from two parts of a run over the same target (Gitleaks first, the rest in the background). Findings
    are normalised again together, so duplicates across the parts merge exactly as in a single run."""
    target = target.resolve()
    files = list_files(target)
    kept = package_bin_files(target, files)
    by_tool = {r.tool: r for r in [*first.runs, *second.runs]}
    runs = [by_tool[t] for t in _ORDER if t in by_tool]
    return L0Result(
        findings=[_mark_vendored(f, kept) for f in normalise([*first.raw, *second.raw])],
        runs=runs,
        coverage=build_coverage(files, runs, kept),
        dependencies=[*first.dependencies, *second.dependencies],
        dependency_note=second.dependency_note or first.dependency_note,
        raw=[*first.raw, *second.raw],
    )
