"""L0 coverage reporter: which files each tool examined, and what nobody looked at.

A silent gap reads as "no findings", so every code file or dependency manifest that no relevant
tool examined is listed with a reason.
"""

import json
import os
from pathlib import Path, PurePosixPath

from vibesecure.l0.types import RAN, ToolRun
from vibesecure.schema.evidence import Frozen

# Priority languages first: these get the deepest rules.
TIER1 = {"python", "typescript", "javascript", "sql"}

_LANGUAGES = {
    ".py": "python", ".pyi": "python",
    ".ts": "typescript", ".tsx": "typescript", ".mts": "typescript", ".cts": "typescript",
    ".js": "javascript", ".jsx": "javascript", ".mjs": "javascript", ".cjs": "javascript",
    ".sql": "sql",
    ".cs": "csharp", ".go": "go", ".c": "c", ".h": "c",
    ".cc": "cpp", ".cpp": "cpp", ".cxx": "cpp", ".hpp": "cpp", ".hh": "cpp",
    ".java": "java", ".kt": "kotlin", ".kts": "kotlin", ".rb": "ruby", ".php": "php",
    ".rs": "rust", ".swift": "swift", ".scala": "scala", ".sh": "shell", ".bash": "shell",
    ".lua": "lua", ".dart": "dart", ".ex": "elixir", ".exs": "elixir", ".r": "r",
}  # fmt: skip

_MANIFEST_NAMES = {
    "package.json", "package-lock.json", "yarn.lock", "pnpm-lock.yaml", "npm-shrinkwrap.json",
    "pipfile.lock", "poetry.lock", "uv.lock", "pdm.lock", "pyproject.toml", "go.mod", "go.sum",
    "cargo.lock", "cargo.toml", "gemfile.lock", "composer.lock", "pom.xml", "gradle.lockfile",
    "packages.lock.json", "pubspec.lock", "mix.lock", "bun.lock",
}  # fmt: skip


# Third-party, generated and tool-cache directories. Their files are listed as "vendored", not as
# gaps: a gap there is not a gap in the project's own code. Gitleaks and the dependency scanners
# still read them.
VENDORED_DIRS = {
    "node_modules", ".venv", "venv", "env", "site-packages", "vendor", "third_party",
    "__pycache__", ".mypy_cache", ".pytest_cache", ".ruff_cache", ".tox", ".nox",
    "dist", "build", ".next", ".nuxt", ".svelte-kit", ".turbo", ".cache", ".gradle",
    "target", "bin", "obj", "coverage", ".terraform",
}  # fmt: skip

_IAC_SUFFIXES = {".tf", ".tfvars", ".bicep", ".hcl"}
_IAC_NAMES = {
    "docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml", "chart.yaml",
}  # fmt: skip


# Manifests that carry no pinned versions on their own: the lockfile beside them is what gets read.
_UNLOCKED = {"package.json", "pyproject.toml", "cargo.toml", "composer.json", "pipfile"}


class FileCoverage(Frozen):
    path: str
    language: str | None = None
    kind: str  # "code", "manifest", "ci", "iac", "vendored" or "other"
    examined_by: list[str] = []
    gaps: list[str] = []


class LanguageCoverage(Frozen):
    language: str
    tier: int
    files: int
    analysed: int  # files the SAST tool examined


class CoverageReport(Frozen):
    files: list[FileCoverage]
    languages: list[LanguageCoverage]

    @property
    def gap_files(self) -> list[FileCoverage]:
        return [f for f in self.files if f.gaps]

    @property
    def vendored_count(self) -> int:
        return sum(f.kind == "vendored" for f in self.files)


def package_bin_files(root: Path, files: list[str]) -> frozenset[str]:
    """Files a project's own package.json names under `bin`, although they sit in a `bin/` folder.

    `bin` is on the build-output list (.NET and Go put binaries there), but in a JavaScript project
    `bin/cli.js` is the command's source. Only a file whose single vendored folder is `bin` counts,
    and only when the package.json naming it is not itself vendored: `dist/bin/x.js` and
    `node_modules/pkg/bin/y.js` stay vendored. Pass the result to `classify` as `kept`.
    """
    present = set(files)
    kept: set[str] = set()
    for rel in files:
        pure = PurePosixPath(rel)
        if pure.name != "package.json" or classify(rel)[0] == "vendored":
            continue
        try:
            data = json.loads((root / rel).read_bytes()[:500_000])
        except (OSError, ValueError):
            continue
        field = data.get("bin") if isinstance(data, dict) else None
        paths = [field] if isinstance(field, str) else (list(field.values()) if isinstance(field, dict) else [])
        for p in paths:
            if not isinstance(p, str):
                continue
            target = (pure.parent / p.removeprefix("./")).as_posix().removeprefix("./")
            dirs = {d.casefold() for d in PurePosixPath(target).parts[:-1]}
            if target in present and dirs & VENDORED_DIRS == {"bin"}:
                kept.add(target)
    return frozenset(kept)


def classify(path: str, kept: frozenset[str] = frozenset()) -> tuple[str, str | None]:
    pure = PurePosixPath(path)
    name = pure.name.casefold()
    parts = [p.casefold() for p in pure.parts[:-1]]
    if path not in kept and any(p in VENDORED_DIRS for p in parts):
        return "vendored", None
    if name in ("action.yml", "action.yaml") or (
        parts[:2] == [".github", "workflows"] and pure.suffix.casefold() in (".yml", ".yaml")
    ):
        return "ci", None
    if (
        name == "dockerfile"
        or name.startswith("dockerfile.")
        or name.endswith(".dockerfile")
        or name in _IAC_NAMES
        or pure.suffix.casefold() in _IAC_SUFFIXES
    ):
        return "iac", None
    if name in _MANIFEST_NAMES or (name.startswith("requirements") and name.endswith(".txt")):
        return "manifest", None
    language = _LANGUAGES.get(PurePosixPath(name).suffix)
    return ("code", language) if language else ("other", None)


def list_files(target: Path) -> list[str]:
    """Every regular file under target (repo-relative, forward slashes), except the .git directory.

    Symlinks are never followed and never listed: they can point outside the repo.
    """
    found: list[str] = []
    stack: list[tuple[str, str]] = [(str(target), "")]
    while stack:
        directory, prefix = stack.pop()
        try:
            with os.scandir(directory) as entries:
                for entry in entries:
                    if entry.is_symlink():
                        continue
                    if entry.is_dir(follow_symlinks=False):
                        if entry.name != ".git":
                            stack.append((entry.path, f"{prefix}{entry.name}/"))
                    elif entry.is_file(follow_symlinks=False):
                        found.append(f"{prefix}{entry.name}")
        except OSError:
            continue  # unreadable directory: skip it rather than fail the whole scan
    return sorted(found)


def _UNLOCKED_OK(path: str, scanned: dict[str, set[str]]) -> bool:
    """True when this unpinned manifest has a lockfile in the same directory that was read."""
    pure = PurePosixPath(path)
    if pure.name.casefold() not in _UNLOCKED:
        return False
    read = scanned.get("osv-scanner", set()) | scanned.get("grype", set())
    return any(
        PurePosixPath(other).parent == pure.parent and other != path
        for other in read
        if classify(other)[0] == "manifest"
    )


def build_coverage(files: list[str], runs: list[ToolRun], kept: frozenset[str] = frozenset()) -> CoverageReport:
    by_tool = {r.tool: r for r in runs}
    ran = {r.tool for r in runs if r.status in RAN}
    scanned = {t: set(by_tool[t].scanned_files) for t in by_tool}

    entries: list[FileCoverage] = []
    for path in files:
        kind, language = classify(path, kept)
        examined: list[str] = []
        gaps: list[str] = []
        if "gitleaks" in ran:
            examined.append("gitleaks")  # scans every file; it does not report what it skipped
        if kind == "code":
            if path in scanned.get("bandit", set()):
                examined.append("bandit")
            if "opengrep" not in ran:
                gaps.append("opengrep did not run: no code analysis")
            elif path in scanned.get("opengrep", set()):
                examined.append("opengrep")
            else:
                gaps.append(
                    f"not analysed by opengrep: no rules for {language}, or excluded "
                    "(gitignore, size limit)"
                )
        elif kind == "manifest":
            readers = [t for t in ("osv-scanner", "grype") if path in scanned.get(t, set())]
            examined += readers
            sibling = _UNLOCKED_OK(path, scanned)
            if not ran & {"osv-scanner", "grype"}:
                gaps.append("no dependency scanner ran: dependencies not checked")
            elif not readers and not sibling:
                gaps.append("dependency manifest not read by osv-scanner or grype")
        elif kind == "ci":
            readers = [t for t in ("zizmor", "actionlint") if path in scanned.get(t, set())]
            examined += readers
            if not ran & {"zizmor", "actionlint"}:
                gaps.append("no GitHub Actions scanner ran")
            elif not readers:
                gaps.append("workflow not analysed by zizmor or actionlint")
        elif kind == "iac":
            if "trivy" not in ran:
                gaps.append("trivy did not run: IaC and container config not checked")
            elif path in scanned.get("trivy", set()):
                examined.append("trivy")
            else:
                gaps.append("not analysed by trivy (no misconfiguration checks for this file)")
        entries.append(
            FileCoverage(path=path, language=language, kind=kind, examined_by=examined, gaps=gaps)
        )

    langs: dict[str, list[FileCoverage]] = {}
    for e in entries:
        if e.language:
            langs.setdefault(e.language, []).append(e)
    summary = [
        LanguageCoverage(
            language=lang,
            tier=1 if lang in TIER1 else 2,
            files=len(group),
            analysed=sum("opengrep" in e.examined_by for e in group),
        )
        for lang, group in sorted(langs.items(), key=lambda kv: (kv[0] not in TIER1, kv[0]))
    ]
    return CoverageReport(files=entries, languages=summary)
