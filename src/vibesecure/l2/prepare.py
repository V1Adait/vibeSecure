"""What code prepares before the review, so the agents spend no tokens on it: the index of files, the scanners' leads, and
the files Gitleaks flagged, which no agent may read (a secret never reaches the model)."""

from __future__ import annotations

import shutil
from collections import defaultdict
from pathlib import Path, PurePosixPath

from vibesecure.l0.coverage import classify, list_files
from vibesecure.l2.prompts import FINDINGS, INDEX, LEADS
from vibesecure.schema.finding import SEVERITY_RANK, Finding

REVIEW_DIR = "review"
MAX_LEADS = 150
MAX_READ = 2_000_000  # bytes; bigger files are listed without a line count


def secret_files(findings: list[Finding]) -> list[str]:
    """Repository-relative files that hold a secret Gitleaks found."""
    return sorted({f.evidence.file for f in findings if any(s.tool == "gitleaks" for s in f.sources) or f.source_tool == "gitleaks"})


def _lines(path: Path) -> str:
    try:
        if path.stat().st_size > MAX_READ:
            return "large"
        data = path.read_bytes()
    except OSError:
        return "?"
    if b"\0" in data[:4096]:
        return "binary"
    return str(data.count(b"\n") + (0 if data.endswith(b"\n") or not data else 1))


def index_text(repo: Path, denied: set[str]) -> str:
    """Every file outside vendored folders, grouped by folder, with its kind and line count."""
    by_dir: dict[str, list[str]] = defaultdict(list)
    vendored = 0
    for rel in list_files(repo):
        kind, language = classify(rel)
        if kind == "vendored":
            vendored += 1
            continue
        pure = PurePosixPath(rel)
        what = language or kind
        note = " (holds a secret: not readable)" if rel in denied else ""
        by_dir[str(pure.parent)].append(f"  {pure.name} | {what} | {_lines(repo / rel)} lines{note}")
    out = [f"# Files of {repo.name} (folder | then file | kind | lines). {vendored} vendored files (node_modules, .venv, dist, ...) are left out.", ""]
    for folder in sorted(by_dir):
        out.append(f"{folder}/" if folder != "." else "./")
        out += sorted(by_dir[folder])
    return "\n".join(out) + "\n"


def leads_text(findings: list[Finding]) -> str:
    shown = sorted(findings, key=lambda f: (-SEVERITY_RANK[f.severity], f.evidence.file, f.evidence.start_line))[:MAX_LEADS]
    out = [f"# What the code scanners flagged ({len(findings)} in project code; the {len(shown)} worst listed). severity | file:line | what | scanner", ""]
    for f in shown:
        tools = ",".join(sorted({s.tool for s in f.sources} or {f.source_tool}))
        title = " ".join(f.title.split())[:140]
        out.append(f"{f.severity.value} | {f.evidence.file}:{f.evidence.start_line} | {title} | {tools}")
    return "\n".join(out) + "\n"


def prepare(out_dir: Path, repo: Path, project_findings: list[Finding], all_findings: list[Finding]) -> tuple[Path, list[str]]:
    """The review's working folder, made fresh, and the files no agent may read."""
    folder = out_dir / REVIEW_DIR
    if folder.exists():
        shutil.rmtree(folder)  # our own folder in our own output directory: answers from an earlier run must not be mixed in
    (folder / FINDINGS).mkdir(parents=True)
    denied = secret_files(all_findings)
    (folder / INDEX).write_text(index_text(repo, set(denied)), encoding="utf-8")
    (folder / LEADS).write_text(leads_text(project_findings), encoding="utf-8")
    return folder, denied
