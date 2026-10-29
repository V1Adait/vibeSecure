"""The registry existence check: do the packages this repo asks for exist, and are they brand new?

AI coding tools invent package names. An invented name that nobody owns can be registered by
anyone, and the next install then runs their code ("slopsquatting"). So every package the repo
declares directly, and every package its code imports without declaring, is looked up on its
public registry (PyPI or npm). Only the public name leaves the machine.

- No package by that name: a finding (high when a manifest declares it, lower for an undeclared
  import, whose package name may differ from the import name in Python).
- First published within NEW_DAYS of the scan: a finding to verify, since new names pulled in by
  generated code are how this attack starts.
- Not asked: dependencies taken from git, a path, a URL or the repo's own workspace; transitive
  dependencies (a lockfile only lists what a resolver already found). When the repo configures a
  private registry, a name missing from the public one is reported as a note, not a finding.
- A lookup that fails (offline, timeout, odd reply) leaves the package unchecked and says so;
  nothing unchecked is read as safe.
"""

import json
import re
import urllib.error
import urllib.parse
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path

from vibesecure.cache.content_hash_cache import ContentHashCache, hash_bytes
from vibesecure.l1.inventory import Inventory, PackageRecord, ResolvedImport
from vibesecure.l1.manifests import read_declared
from vibesecure.l1.registry import Fetch
from vibesecure.schema.evidence import Evidence, SyntaxSpan
from vibesecure.schema.finding import Finding, FixType, Layer, Severity, stable_finding_id

CHECK_MISSING = "registry.package-not-found"
CHECK_NEW = "registry.package-very-new"
NEW_DAYS = 30
CACHE_KIND, CACHE_VERSION = "registry-existence", "1"
WORKERS = 16  # lookups wait on the network, not on us
REGISTRY = {"pypi": "PyPI", "npm": "npm"}
# Specs that do not come from the public registry.
_NPM_NOT_REGISTRY = ("file:", "link:", "workspace:", "git", "github:", "gitlab:", "bitbucket:", "http:", "https:", "portal:", "patch:")
_PY_PRIVATE_INDEX = re.compile(r"(?im)^\s*(-i\s|--index-url|--extra-index-url|index-url\s*=|extra-index-url\s*=)|\[\[tool\.(uv\.index|poetry\.source)\]\]|\[\[?tool\.pdm\.source")
_NPMRC_SCOPE = re.compile(r"(?m)^\s*(@[\w.-]+):registry\s*=")
_NPMRC_DEFAULT = re.compile(r"(?m)^\s*registry\s*=\s*(\S+)")


@dataclass
class RegistryResult:
    ran: bool = False
    findings: list[Finding] = field(default_factory=list)
    checked: int = 0
    not_found: list[str] = field(default_factory=list)
    new: list[str] = field(default_factory=list)
    not_checked: list[str] = field(default_factory=list)  # "<package>: <reason>"
    notes: list[str] = field(default_factory=list)
    not_run_reason: str = ""

    def summary(self) -> str:
        if not self.ran:
            return f"did not run ({self.not_run_reason})"
        text = f"{self.checked} package(s) looked up: {len(self.not_found)} not found, {len(self.new)} first published in the last {NEW_DAYS} days"
        if self.not_checked:
            text += f", {len(self.not_checked)} could not be checked"
        return text


@dataclass(frozen=True)
class _Answer:
    status: str  # "exists", "missing", "unknown"
    created: str | None = None  # ISO date of the first release, when the registry says
    reason: str = ""


def _from_registry(pkg: PackageRecord) -> bool:
    """True when at least one direct declaration takes the package from the public registry."""
    for d in pkg.declared:
        if not d.direct:
            continue
        spec = (d.spec or "").strip()
        if pkg.ecosystem == "npm":
            if spec.startswith("npm:"):  # an alias: the real package is named in the spec
                continue
            if spec.lower().startswith(_NPM_NOT_REGISTRY) or ("/" in spec and not spec.startswith(("^", "~", ">", "<", "=", "*"))):
                continue
        elif spec.startswith(("@", "git+", "path:", "url:")):  # `name @ url`, a git or path dependency
            continue
        return True
    return False


def _workspace_names(root: Path, files: list[str]) -> set[str]:
    """Names of packages defined in the repo itself: they are not looked up on a public registry."""
    names: set[str] = set()
    for f in files:
        base = f.rsplit("/", 1)[-1]
        try:
            if base == "package.json":
                name = json.loads((root / f).read_text(encoding="utf-8", errors="replace")).get("name")
                if isinstance(name, str):
                    names.add(f"npm:{name}")
            elif base == "pyproject.toml":
                m = re.search(r'(?m)^\s*name\s*=\s*"([^"]+)"', (root / f).read_text(encoding="utf-8", errors="replace"))
                if m:
                    names.add(f"pypi:{re.sub(r'[-_.]+', '-', m.group(1)).lower()}")
        except (OSError, ValueError, AttributeError):
            continue
    return names


def _private_registries(root: Path, files: list[str]) -> tuple[bool, bool, set[str]]:
    """(python private index configured, npm default registry is private, npm scopes on a private registry)."""
    py_private, npm_private, scopes = False, False, set()
    for f in files:
        base = f.rsplit("/", 1)[-1].lower()
        if base not in (".npmrc", "pyproject.toml", "pip.conf", "pip.ini", "uv.toml", "poetry.toml") and not (base.startswith("requirements") and base.endswith(".txt")):
            continue
        try:
            text = (root / f).read_text(encoding="utf-8", errors="replace")[:200_000]
        except OSError:
            continue
        if base == ".npmrc":
            scopes |= set(_NPMRC_SCOPE.findall(text))
            if any("registry.npmjs.org" not in url for url in _NPMRC_DEFAULT.findall(text)):
                npm_private = True
        elif _PY_PRIVATE_INDEX.search(text) or base in ("pip.conf", "pip.ini"):
            py_private = True
    return py_private, npm_private, scopes


def _provider(import_name: str, locked: set[str]) -> str | None:
    """A locked Python package that evidently provides an import whose name is not a package name:
    `pyyaml` for `yaml`, `opentelemetry-api` for `opentelemetry`, `python-dateutil` for `dateutil`.
    The import name must be the whole package name after `py`, or one of its hyphen-separated words;
    a longer invented name (`langchain-magic`) is never matched by a shorter real one (`langchain`)."""
    want = re.sub(r"[-_.]+", "-", import_name).lower()
    for name in sorted(locked - {want}):
        if name == f"py{want}" or (len(want) > 2 and want in name.split("-")):
            return name
    return None


def _ask(ecosystem: str, name: str, fetch: Fetch, cache: ContentHashCache | None) -> _Answer:
    key = hash_bytes(f"{ecosystem}:{name}".encode())
    if cache is not None and (hit := cache.get(key, CACHE_KIND, CACHE_VERSION)) is not None:
        data = json.loads(hit)
        return _Answer(data["status"], data.get("created"))
    url = (f"https://pypi.org/pypi/{urllib.parse.quote(name)}/json" if ecosystem == "pypi"
           else f"https://registry.npmjs.org/{urllib.parse.quote(name, safe='@')}")  # fmt: skip
    try:
        doc = json.loads(fetch(url))
    except urllib.error.HTTPError as exc:
        if exc.code not in (404, 410):
            return _Answer("unknown", reason=f"the registry answered {exc.code}")
        answer = _Answer("missing")
    except ValueError as exc:
        if "too large" not in str(exc):
            return _Answer("unknown", reason="unreadable reply")
        answer = _Answer("exists")  # only long-established packages have a document this large
    except (urllib.error.URLError, OSError) as exc:
        return _Answer("unknown", reason=f"no answer ({type(exc).__name__})")
    else:
        answer = _Answer("exists", _created(ecosystem, doc))
    if cache is not None:
        cache.put(key, CACHE_KIND, CACHE_VERSION, json.dumps({"status": answer.status, "created": answer.created}))
    return answer


def _created(ecosystem: str, doc: object) -> str | None:
    """The date of the first release, as the registry records it."""
    if not isinstance(doc, dict):
        return None
    if ecosystem == "npm":
        created = (doc.get("time") or {}).get("created") if isinstance(doc.get("time"), dict) else None
        return str(created)[:10] if created else None
    times = [str(f.get("upload_time_iso_8601") or f.get("upload_time") or "")[:10]
             for files in (doc.get("releases") or {}).values() if isinstance(files, list) for f in files if isinstance(f, dict)]  # fmt: skip
    times = [t for t in times if len(t) == 10]
    return min(times) if times else None


def _manifest_evidence(root: Path, file: str, display: str) -> Evidence:
    """Where the manifest names the package: the first whole-word occurrence of the name."""
    try:
        data = (root / file).read_bytes()
    except OSError:
        data = b""
    m = re.search(rb"(?<![\w@./-])" + re.escape(display.encode()) + rb"(?![\w./-])", data)
    if m is None:
        return Evidence(file=file, start_line=1, end_line=1, span=SyntaxSpan(node_type="file_level", start_byte=0, end_byte=0), extraction_method="registry lookup")
    line = data.count(b"\n", 0, m.start()) + 1
    return Evidence(file=file, start_line=line, end_line=line, span=SyntaxSpan(node_type="manifest_entry", start_byte=m.start(), end_byte=m.end()),
                    extraction_method="registry lookup")  # fmt: skip


def _finding(check: str, pkg: PackageRecord, ev: Evidence, severity: Severity, confidence: float, title: str, message: str,
             verify: bool, created: str | None) -> Finding:  # fmt: skip
    node = f"pkg:{pkg.ecosystem}/{pkg.name}"
    return Finding(
        id=stable_finding_id(check, ev.file, [node]), check_id=check, layer=Layer.L1, severity=severity, confidence=confidence,
        title=title, message=message, source_tool="vibesecure", evidence=ev, node_ids=[node], fix_type=FixType.GUIDANCE,
        needs_verification=verify, category="supply-chain", cwe=["CWE-1357"],
        attrs={"ecosystem": pkg.ecosystem, "package": pkg.name, "registry": REGISTRY[pkg.ecosystem], "first_published": created},
    )  # fmt: skip


def check_registry(root: Path, files: list[str], inventory: Inventory, fetch: Fetch | None, cache: ContentHashCache | None = None,
                   now: datetime | None = None) -> RegistryResult:  # fmt: skip
    result = RegistryResult()
    if fetch is None:
        result.not_run_reason = "no network access for registry lookups"
        return result
    result.ran = True
    today = (now or datetime.now(UTC)).date()
    own = _workspace_names(root, files)
    py_private, npm_private, scopes = _private_registries(root, files)
    locked = {d.name for d in read_declared(root, files)[0] if d.ecosystem == "pypi"}  # lockfiles too, not only what the inventory keeps
    imports: dict[str, ResolvedImport] = {}
    for r in sorted(inventory.imports, key=lambda r: (r.imp.file, r.imp.start_byte)):
        if r.package and r.ecosystem:
            imports.setdefault(f"{r.ecosystem}:{r.package}", r)
    todo: list[PackageRecord] = []
    for pkg in sorted(inventory.packages, key=lambda p: p.key):
        if pkg.key in own or pkg.ecosystem not in REGISTRY:
            continue
        if pkg.undeclared or _from_registry(pkg):
            todo.append(pkg)
    with ThreadPoolExecutor(max_workers=WORKERS) as pool:
        answers = list(pool.map(lambda p: _ask(p.ecosystem, p.name, fetch, cache), todo))
    for pkg, answer in zip(todo, answers, strict=True):
        registry = REGISTRY[pkg.ecosystem]
        if answer.status == "unknown":
            result.not_checked.append(f"{pkg.key}: {answer.reason}")
            continue
        result.checked += 1
        private = py_private if pkg.ecosystem == "pypi" else (npm_private or pkg.name.split("/")[0] in scopes)
        declared = sorted({d.source for d in pkg.declared if d.direct})
        if declared:
            ev = _manifest_evidence(root, declared[0], pkg.display)
            where = f"{declared[0]} declares it"
        elif (imp := imports.get(pkg.key)) is not None:
            ev = Evidence(file=imp.imp.file, start_line=imp.imp.start_line, end_line=imp.imp.end_line,
                          span=SyntaxSpan(node_type="import" if imp.imp.end_byte else "file_level", start_byte=imp.imp.start_byte, end_byte=imp.imp.end_byte),
                          extraction_method="registry lookup")  # fmt: skip
            where = f"{imp.imp.file} imports it and no manifest declares it"
        else:
            continue
        if answer.status == "missing":
            if private:
                result.notes.append(f"{pkg.display} is not on {registry}, but the repo configures a private registry for it, so it may live there")
                continue
            if not declared and pkg.ecosystem == "pypi" and (provider := _provider(pkg.name, locked)):
                result.notes.append(f"the import {pkg.display} is not a {registry} package name; {provider}, which the repo locks, provides it")
                continue
            result.not_found.append(pkg.key)
            guessed = pkg.ecosystem == "pypi" and not declared and pkg.inferred_name
            result.findings.append(_finding(
                CHECK_MISSING, pkg, ev, Severity.HIGH if declared else Severity.MEDIUM, 0.5 if guessed else 0.9,
                f"Package {pkg.display} does not exist on {registry}",
                f"{where}, but no package by that name exists on {registry}. The name may have been invented by an AI coding tool or "
                f"mistyped. Anyone can register an unused name, and the next install would then run their code."
                + (" The import name may differ from the package name, so check which package was meant." if guessed else ""),
                verify=guessed, created=None,
            ))  # fmt: skip
        elif answer.created:
            age = (today - datetime.strptime(answer.created, "%Y-%m-%d").date()).days
            if 0 <= age <= NEW_DAYS:
                result.new.append(pkg.key)
                result.findings.append(_finding(
                    CHECK_NEW, pkg, ev, Severity.MEDIUM, 0.6, f"Package {pkg.display} was first published {age} day(s) ago",
                    f"{where}. {pkg.display} first appeared on {registry} on {answer.created}. Brand-new packages pulled in by "
                    "AI-written code are how name-squatting attacks start: check that it is the package you meant and who publishes it.",
                    verify=True, created=answer.created,
                ))  # fmt: skip
    return result


__all__ = ["CHECK_MISSING", "CHECK_NEW", "NEW_DAYS", "RegistryResult", "check_registry"]
