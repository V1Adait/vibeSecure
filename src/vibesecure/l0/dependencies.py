"""The dependency tree, from the lockfiles: which packages are locked, which are direct, and what pulls each one in.

Read by Trivy, which is already one of our scanners (decided 2026-10-28: reuse the scanners, write
no lockfile parser). One extra `trivy fs` run writes a CycloneDX bill of materials: every lockfile is
an application whose direct children are its direct dependencies, and every package lists the
packages it depends on. Dev dependencies are included, so dev-only packages can be told apart later
(L1, with the manifests). The run is hardened like the misconfiguration run: no repo .trivyignore,
no trivy.yaml, no vulnerability database update, nothing executed. Only Python and JavaScript
packages are kept.
"""

import json
import re
import urllib.parse
from collections import defaultdict, deque
from pathlib import Path
from typing import Any

from vibesecure.l0.runner import run
from vibesecure.schema.evidence import Frozen

_PURL = re.compile(r"^pkg:(pypi|npm)/([^@?#]+)@([^?#]+)")


class DependencyFact(Frozen):
    ecosystem: str  # "pypi" or "npm"
    name: str  # normalised like the inventory: PEP 503 for PyPI
    version: str
    lockfile: str  # repo-relative lockfile the package is locked in
    direct: bool  # the lockfile's project depends on it directly
    parents: list[str] = []  # packages in this lockfile that depend on it


def _name(ecosystem: str, raw: str) -> str:
    name = urllib.parse.unquote(raw)
    return re.sub(r"[-_.]+", "-", name).lower() if ecosystem == "pypi" else name


def parse_sbom(raw: dict[str, Any]) -> list[DependencyFact]:
    """One fact per package per lockfile it is locked in."""
    comps = {c["bom-ref"]: c for c in raw.get("components", []) if isinstance(c, dict) and "bom-ref" in c}
    depends = {d["ref"]: [r for r in d.get("dependsOn", []) if r in comps] for d in raw.get("dependencies", []) if isinstance(d, dict) and "ref" in d}
    libs: dict[str, tuple[str, str, str]] = {}  # bom-ref -> (ecosystem, name, version)
    for ref, c in comps.items():
        m = _PURL.match(str(c.get("purl") or ""))
        if c.get("type") == "library" and m:
            libs[ref] = (m.group(1), _name(m.group(1), m.group(2)), urllib.parse.unquote(m.group(3)))
    facts: list[DependencyFact] = []
    for ref, c in sorted(comps.items(), key=lambda kv: str(kv[1].get("name"))):
        if c.get("type") != "application":
            continue
        lockfile = str(c.get("name") or "").replace("\\", "/")
        direct = {r for r in depends.get(ref, []) if r in libs}
        reached, queue = set(direct), deque(sorted(direct))
        while queue:
            for child in depends.get(queue.popleft(), []):
                if child in libs and child not in reached:
                    reached.add(child)
                    queue.append(child)
        parents: dict[str, set[str]] = defaultdict(set)
        for lib in reached:
            for child in depends.get(lib, []):
                if child in reached:
                    parents[child].add(libs[lib][1])
        for lib in sorted(reached, key=lambda r: libs[r]):
            eco, name, version = libs[lib]
            facts.append(DependencyFact(ecosystem=eco, name=name, version=version, lockfile=lockfile, direct=lib in direct,
                                        parents=sorted(parents.get(lib, set()))))  # fmt: skip
    return facts


def run_trivy_sbom(binary: Path, target: Path, work_dir: Path, cache_dir: Path, timeout: float = 900.0) -> tuple[list[DependencyFact], str]:
    """(facts, note): the note says why there are none, when there are none."""
    work_dir.mkdir(parents=True, exist_ok=True)
    out = work_dir / "trivy-sbom.json"
    out.unlink(missing_ok=True)
    cmd = [
        str(binary), "fs",
        "--format", "cyclonedx", "--output", str(out),
        "--scanners", "license",  # no vulnerability scan here: OSV-Scanner and Grype do that
        "--include-dev-deps",
        "--skip-db-update", "--disable-telemetry", "--skip-version-check",
        "--ignorefile", "", "--config", "",  # the repo's own Trivy settings are never read
        "--cache-dir", str(cache_dir / "trivy"),
        "--timeout", f"{int(timeout)}s", "--quiet",
        str(target),
    ]  # fmt: skip
    result = run(cmd, cwd=work_dir, timeout=timeout + 30)
    if result.timed_out:
        return [], f"the dependency tree was not read: trivy gave no result after {timeout:.0f}s"
    try:
        facts = parse_sbom(json.loads(out.read_text(encoding="utf-8")))
    except (OSError, ValueError, KeyError, TypeError) as exc:
        return [], f"the dependency tree was not read: {type(exc).__name__} (exit {result.returncode})"
    return facts, "" if facts else "no lockfile with Python or JavaScript packages"


__all__ = ["DependencyFact", "parse_sbom", "run_trivy_sbom"]
