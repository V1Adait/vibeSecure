"""Ship's infrastructure items (decided 2026-11-20, option B): I1 from OSV-Scanner alone, refuted or confirmed hit by
hit by the agent; I3, I5 and I6 by our own code from the Dockerfiles and the GitHub workflow files. No Trivy, zizmor or
actionlint. Workflow files are read as text (no YAML loader is approved), nothing in them is run.
"""

from __future__ import annotations

import re
from collections.abc import Collection
from pathlib import Path, PurePosixPath

from vibesecure.improve.code_checks import Repo, _line, _result, _is_dockerfile
from vibesecure.l0.binaries import Fetcher, download
from vibesecure.l0.scan import L0Result, run_l0
from vibesecure.l0.types import RAN
from vibesecure.schema.finding import Finding, Severity
from vibesecure.schema.ship import DependencyVerdict, How, HitVerdict, ItemResult, ItemState, Quote
from vibesecure.improve.words import count

# --- I1: vulnerable production dependencies ----------------------------------------------------------------------

# Lockfile groups that only development uses. A package in no group, or in any other group, counts as production.
DEV_GROUPS = frozenset({"dev", "development", "test", "tests", "lint", "docs", "typing"})
OSV = "osv-scanner"


def run_osv(repo: Path, work_dir: Path, cache_dir: Path, fetch: Fetcher = download) -> L0Result:
    """OSV-Scanner through the L0 runner: pinned, checksum-checked, our own empty config, never --call-analysis."""
    return run_l0(repo, work_dir, cache_dir, fetch=fetch, only=[OSV])


def osv_ran(result: L0Result) -> bool:
    return any(r.tool == OSV and r.status in RAN for r in result.runs)


def is_dev(f: Finding) -> bool:
    groups = f.attrs.get("dependency_groups")
    return isinstance(groups, list) and bool(groups) and all(str(g).lower() in DEV_GROUPS for g in groups)


def osv_hits(findings: list[Finding]) -> list[Finding]:
    """The hits the agent is given: critical or high, production dependencies only; a malicious package always."""
    keep = []
    for f in findings:
        if f.source_tool != OSV:
            continue
        if f.check_id == "osv.malicious-package" or (f.severity in (Severity.CRITICAL, Severity.HIGH) and not is_dev(f)):
            keep.append(f)
    return keep


def _name(f: Finding) -> str:
    return f"{f.attrs.get('package')} {f.attrs.get('version')} ({f.attrs.get('ecosystem')}): {f.check_id.split('.')[-1]} {f.title.split(': ')[-1]}"


# A path where a package may be named without the deployed app using it: tests, scripts, build and tooling config.
_NOT_SHIPPED = re.compile(
    r"(?i)(^|/)(tests?|__tests__|spec|specs|e2e|scripts?|tools|docs?|examples?|benchmarks?|\.github)/"
    r"|(^|/)(test_[^/]*|[^/]*_test\.[^/]*|[^/]*\.(test|spec)\.[^/]*|conftest\.py|setup\.py|noxfile\.py|fabfile\.py"
    r"|[^/]*\.config\.[a-z]+)$"
)


def _spellings(package: str) -> list[str]:
    base = package.lower()
    return sorted({base, base.replace("-", "_"), base.replace("_", "-"), base.replace(".", "_")} - {""})


def refutations_code_can_doubt(hits: Collection[Finding], verdicts: Collection[DependencyVerdict], repo: Repo) -> list[DependencyVerdict]:
    """The refutations whose package the application's own shipped code still names. A quote proves a line exists, not that
    a package is absent, so a refutation of "never imported" is only believed while no non-test, non-build code file
    mentions the package. Matching is on the package's name, so a differing import name (PyYAML, imported as yaml) is not
    caught here; the agent's answer stands then. These are turned back into unsettled hits by the caller: a warning,
    never a pass."""
    named = {f.id: str(f.attrs.get("package") or "") for f in hits}
    shipped = [(rel, repo.text(rel)) for rel in repo.code() if not _NOT_SHIPPED.search(rel)]
    doubted = []
    for v in verdicts:
        package = named.get(v.finding)
        if v.verdict is not HitVerdict.REFUTED or not package:
            continue
        pattern = re.compile(r"(?i)(?<![A-Za-z0-9_])(?:" + "|".join(re.escape(n) for n in _spellings(package)) + r")(?![A-Za-z0-9_])")
        if any(pattern.search(text) for _, text in shipped):
            doubted.append(v)
    return doubted


def i1(ran: bool, hits: list[Finding], verdicts: Collection[DependencyVerdict] = ()) -> ItemResult:
    """`verdicts` are the agent's answers whose quotes code has already found (step 5). A confirmed hit blocks, a refuted
    one is dropped and listed, an unsettled one warns."""
    if not ran:
        return ItemResult(item="I1", state=ItemState.NOT_CHECKED, reason="OSV-Scanner did not run")
    if not hits:
        return ItemResult(item="I1", state=ItemState.PASSED, by=How.SCANNER,
                          reason="no critical or high advisory in a production dependency")  # fmt: skip
    by_id = {v.finding: v for v in verdicts}
    confirmed = [f for f in hits if (v := by_id.get(f.id)) and v.verdict is HitVerdict.CONFIRMED]
    refuted = [f for f in hits if (v := by_id.get(f.id)) and v.verdict is HitVerdict.REFUTED]
    open_ = [f for f in hits if f not in confirmed and f not in refuted]
    obs = [f"confirmed: {_name(f)}" for f in confirmed] + [f"open: {_name(f)}" for f in open_]
    obs += [f"refuted: {_name(f)} ({by_id[f.id].reason[:200]})" for f in refuted]
    quotes = [q for f in confirmed for q in by_id[f.id].quotes]
    if confirmed:
        return ItemResult(item="I1", state=ItemState.FAILED, blocks=True, by=How.AGENT, quotes=quotes[:10],
                          reason=f"{count(len(confirmed), 'vulnerable package')} the app uses", observations=obs)  # fmt: skip
    if open_:
        return ItemResult(item="I1", state=ItemState.FAILED, blocks=False, by=How.SCANNER, observations=obs,
                          reason=f"{len(open_)} advisory(ies) the agent could neither confirm nor refute")  # fmt: skip
    return ItemResult(item="I1", state=ItemState.PASSED, by=How.AGENT, quotes=[q for f in refuted for q in by_id[f.id].quotes][:10],
                      reason=f"every advisory ({len(refuted)}) was refuted: the app does not use the affected code",
                      observations=obs)  # fmt: skip


# --- I3: the container -------------------------------------------------------------------------------------------

_FROM = re.compile(r"(?im)^\s*FROM\s+(?:--\S+\s+)*(\S+)(?:\s+AS\s+(\S+))?")
_USER = re.compile(r"(?im)^\s*USER\s+(\S+)")


def i3(repo: Repo) -> ItemResult:
    files = [f for f in repo.own() if _is_dockerfile(f)]
    if not files:
        return ItemResult(item="I3", state=ItemState.NOT_APPLICABLE, by=How.CODE, reason="no Dockerfile")
    quotes, why = [], []
    for rel in files:
        text = repo.text(rel)
        stages: set[str] = set()
        for m in _FROM.finditer(text):
            image, alias = m.group(1), m.group(2)
            if alias:
                stages.add(alias.lower())
            if image.lower() in stages or image.lower() == "scratch" or "$" in image:
                continue
            tag = image.rsplit("/", 1)[-1]
            if "@sha256:" not in image and (":" not in tag or tag.endswith(":latest")):
                quotes.append(Quote(file=rel, quote=_line(text, m.start())))
                why.append(f"{rel}: base image {image} is not pinned to a version or digest")
        users = _USER.findall(text)
        if not users or users[-1].split(":")[0].lower() in ("root", "0"):
            why.append(f"{rel}: the container runs as root (no USER to a non-root user)")
            if users:
                quotes.append(Quote(file=rel, quote=f"USER {users[-1]}"))
    if why:
        return _result("I3", ItemState.FAILED, "; ".join(why), quotes)
    return _result("I3", ItemState.PASSED, "every image runs as a non-root user from a pinned base image")


# --- I5, I6: GitHub Actions ----------------------------------------------------------------------------------------


def workflows(repo: Repo) -> list[str]:
    return [f for f in repo.files if f.startswith(".github/workflows/") and PurePosixPath(f).suffix in (".yml", ".yaml")]


_RUN = re.compile(r"^(\s*)(?:-\s+)?run:\s*(.*)$")
_UNTRUSTED = re.compile(r"\$\{\{\s*(?:github\.event\.[\w.\[\]'\"*-]+|github\.head_ref)\s*\}\}")
_PRT = re.compile(r"(?m)^\s*(?:on:\s*\[?.*\bpull_request_target\b|pull_request_target\s*:|-\s*pull_request_target\s*$)")
_PR_HEAD = re.compile(r"\$\{\{\s*(?:github\.event\.pull_request\.head\.(?:sha|ref)|github\.head_ref)\s*\}\}")


def _run_lines(text: str) -> list[tuple[int, str]]:
    """(offset, line) for every line of a `run:` script: the line itself, and a block scalar's indented lines."""
    out: list[tuple[int, str]] = []
    lines = text.splitlines(keepends=True)
    pos, i = 0, 0
    offsets = []
    for ln in lines:
        offsets.append(pos)
        pos += len(ln)
    while i < len(lines):
        m = _RUN.match(lines[i].rstrip("\r\n"))
        if not m:
            i += 1
            continue
        indent, rest = len(m.group(1)), m.group(2)
        out.append((offsets[i], lines[i]))
        i += 1
        if rest.strip() in ("|", ">", "|-", ">-", "|+", ">+") or not rest.strip():
            while i < len(lines) and (not lines[i].strip() or len(lines[i]) - len(lines[i].lstrip()) > indent):
                out.append((offsets[i], lines[i]))
                i += 1
    return out


def i5(repo: Repo) -> ItemResult:
    files = workflows(repo)
    if not files:
        return ItemResult(item="I5", state=ItemState.NOT_APPLICABLE, by=How.CODE, reason="no GitHub workflow")
    quotes, why = [], []
    for rel in files:
        text = repo.text(rel)
        for _, line in _run_lines(text):
            if _UNTRUSTED.search(line):
                quotes.append(Quote(file=rel, quote=line.strip()[:200]))
                why.append(f"{rel}: untrusted event text is pasted into a shell script")
        if _PRT.search(text) and (m := _PR_HEAD.search(text)):
            quotes.append(Quote(file=rel, quote=_line(text, m.start())))
            why.append(f"{rel}: pull_request_target checks out or uses the pull request's own code")
    if why:
        return _result("I5", ItemState.FAILED, "; ".join(sorted(set(why))), quotes)
    return _result("I5", ItemState.PASSED, "no workflow pastes untrusted event text into a script or runs a pull request's code with secrets")


_USES = re.compile(r"(?m)^\s*(?:-\s+)?uses:\s*['\"]?([^\s'\"#]+)")
_SHA = re.compile(r"@[0-9a-f]{40}$")
_JOBS = re.compile(r"(?m)^jobs:\s*$")
_TOP_PERMS = re.compile(r"(?m)^permissions:")


def i6(repo: Repo) -> ItemResult:
    files = workflows(repo)
    if not files:
        return ItemResult(item="I6", state=ItemState.NOT_APPLICABLE, by=How.CODE, reason="no GitHub workflow")
    quotes, why = [], []
    for rel in files:
        text = repo.text(rel)
        for m in _USES.finditer(text):
            ref = m.group(1)
            if ref.startswith(("./", "docker://")) or _SHA.search(ref):
                continue
            quotes.append(Quote(file=rel, quote=_line(text, m.start())))
            why.append(f"{rel}: {ref} is not pinned to a commit")
        jobs = _JOBS.search(text)
        job_perms = jobs is not None and "permissions:" in text[jobs.end():]
        if not _TOP_PERMS.search(text) and not job_perms:
            why.append(f"{rel}: no permissions block, so the token gets the repository's default permissions")
    if why:
        return _result("I6", ItemState.FAILED, f"{count(len(why), 'problem')}: " + "; ".join(why[:8]) + (" …" if len(why) > 8 else ""), quotes)
    return _result("I6", ItemState.PASSED, "every action is pinned to a commit and every workflow sets its permissions")
