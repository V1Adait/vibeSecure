"""Metadata of packages that are already installed in the repo (site-packages, node_modules).

Read from files only: METADATA / RECORD / top_level.txt for Python, package.json for npm. This gives
exact module-to-package mapping and a description of each package with no network call. The text
is attacker-controlled, so it is capped here and sanitised again before it reaches a model.
"""

import json
import re
from email.parser import Parser
from pathlib import Path, PurePosixPath

from vibesecure.l1.manifests import Ecosystem, normalise_pypi
from vibesecure.schema.evidence import Frozen

_MAX_DESCRIPTION = 4000
_DIST_INFO = re.compile(r"(?:^|/)site-packages/([^/]+)\.dist-info/METADATA$", re.IGNORECASE)
_NODE_PKG = re.compile(r"(?:^|/)node_modules/((?:@[^/]+/)?[^/]+)/package\.json$")


class InstalledPackage(Frozen):
    ecosystem: Ecosystem
    name: str  # normalised
    display: str
    version: str | None
    summary: str = ""
    keywords: list[str] = []
    classifiers: list[str] = []
    requires: list[str] = []  # names of the packages it depends on
    description: str = ""  # capped, still untrusted
    modules: list[str] = []  # Python top-level import names
    path: str


def _split_requires(values: list[str]) -> list[str]:
    names: list[str] = []
    for value in values:
        if "extra ==" in value:
            continue
        match = re.match(r"\s*([A-Za-z0-9][A-Za-z0-9._-]*)", value)
        if match:
            names.append(normalise_pypi(match.group(1)))
    return sorted(set(names))


def _python_modules(root: Path, dist_dir: Path) -> list[str]:
    top = dist_dir / "top_level.txt"
    if top.exists():
        return [m.strip() for m in top.read_text(encoding="utf-8", errors="replace").splitlines() if m.strip()]
    record = dist_dir / "RECORD"
    modules: set[str] = set()
    if record.exists():
        for line in record.read_text(encoding="utf-8", errors="replace").splitlines():
            first = line.split(",", 1)[0].replace("\\", "/")
            head = first.split("/", 1)[0]
            if head and not head.endswith((".dist-info", ".data")) and not head.startswith(("..", "_")):
                modules.add(head[:-3] if head.endswith(".py") else head)
    return sorted(modules)


def read_installed(root: Path, files: list[str]) -> list[InstalledPackage]:
    out: list[InstalledPackage] = []
    for rel in files:
        match = _DIST_INFO.search(rel)
        if match:
            try:
                msg = Parser().parsestr((root / rel).read_text(encoding="utf-8", errors="replace"))
            except OSError:
                continue
            name = msg.get("Name") or match.group(1).rsplit("-", 1)[0]
            body = msg.get_payload()
            out.append(
                InstalledPackage(
                    ecosystem="pypi", name=normalise_pypi(name), display=name,
                    version=msg.get("Version"), summary=(msg.get("Summary") or "")[:500],
                    keywords=[k.strip() for k in (msg.get("Keywords") or "").replace(";", ",").split(",") if k.strip()][:30],
                    classifiers=(msg.get_all("Classifier") or [])[:60],
                    requires=_split_requires(msg.get_all("Requires-Dist") or []),
                    description=(body if isinstance(body, str) else "")[:_MAX_DESCRIPTION],
                    modules=_python_modules(root, (root / rel).parent), path=rel,
                )
            )  # fmt: skip
            continue
        match = _NODE_PKG.search(rel)
        if match and rel.count("node_modules/") == 1:  # top level only: nested copies are duplicates
            try:
                data = json.loads((root / rel).read_text(encoding="utf-8", errors="replace"))
            except (OSError, ValueError):
                continue
            if not isinstance(data, dict):
                continue
            out.append(
                InstalledPackage(
                    ecosystem="npm", name=str(data.get("name") or match.group(1)),
                    display=str(data.get("name") or match.group(1)),
                    version=str(data["version"]) if data.get("version") else None,
                    summary=str(data.get("description") or "")[:500],
                    keywords=[str(k) for k in (data.get("keywords") or []) if isinstance(k, str)][:30],
                    requires=sorted((data.get("dependencies") or {}).keys())[:100],
                    path=rel,
                )
            )  # fmt: skip
    return out


def module_map(packages: list[InstalledPackage]) -> dict[str, list[str]]:
    """Python import name -> installed distribution names (several for namespace packages)."""
    mapping: dict[str, list[str]] = {}
    for pkg in packages:
        if pkg.ecosystem != "pypi":
            continue
        for module in pkg.modules:
            mapping.setdefault(module, []).append(pkg.name)
    return mapping


def is_vendored_path(path: str) -> bool:
    parts = [p.lower() for p in PurePosixPath(path).parts]
    return "site-packages" in parts or "node_modules" in parts
