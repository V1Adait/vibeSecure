"""Package metadata for classification: from the installed copy when there is one, else from the
public registry (PyPI or npm), cached per package and version.

Only public package names leave the machine. Everything returned is untrusted text.
"""

import json
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable

from vibesecure.cache.content_hash_cache import ContentHashCache, hash_bytes
from vibesecure.l1.installed import InstalledPackage
from vibesecure.l1.manifests import Ecosystem
from vibesecure.schema.evidence import Frozen

Fetch = Callable[[str], bytes]
METADATA_VERSION = "1"
_MAX_BYTES = 2_000_000
_DESCRIPTION_CAP = 4000


class PackageMetadata(Frozen):
    ecosystem: Ecosystem
    name: str
    version: str | None = None
    summary: str = ""
    keywords: list[str] = []
    classifiers: list[str] = []
    requires: list[str] = []
    description: str = ""
    source: str  # "installed", "pypi", "npm" or "none"


def http_fetch(url: str) -> bytes:
    request = urllib.request.Request(url, headers={"User-Agent": "vibesecure (package classification)"})
    with urllib.request.urlopen(request, timeout=20) as response:  # noqa: S310 - fixed https hosts
        data: bytes = response.read(_MAX_BYTES + 1)
    if len(data) > _MAX_BYTES:
        raise ValueError("response too large")
    return data


def from_installed(pkg: InstalledPackage) -> PackageMetadata:
    return PackageMetadata(
        ecosystem=pkg.ecosystem, name=pkg.name, version=pkg.version, summary=pkg.summary,
        keywords=pkg.keywords, classifiers=pkg.classifiers, requires=pkg.requires,
        description=pkg.description[:_DESCRIPTION_CAP], source="installed",
    )  # fmt: skip


def _pypi(name: str, version: str | None, fetch: Fetch) -> PackageMetadata:
    path = f"{urllib.parse.quote(name)}/{urllib.parse.quote(version)}/json" if version else f"{urllib.parse.quote(name)}/json"
    info = json.loads(fetch(f"https://pypi.org/pypi/{path}"))["info"]
    requires = [r.split(";")[0].split()[0].split("[")[0].split("<")[0].split(">")[0].split("=")[0].split("!")[0].split("~")[0].lower()
                for r in (info.get("requires_dist") or []) if "extra ==" not in r]
    return PackageMetadata(
        ecosystem="pypi", name=name, version=info.get("version") or version,
        summary=str(info.get("summary") or "")[:500],
        keywords=[k.strip() for k in str(info.get("keywords") or "").replace(";", ",").split(",") if k.strip()][:30],
        classifiers=list(info.get("classifiers") or [])[:60], requires=sorted(set(requires)),
        description=str(info.get("description") or "")[:_DESCRIPTION_CAP], source="pypi",
    )  # fmt: skip


def _npm(name: str, version: str | None, fetch: Fetch) -> PackageMetadata:
    quoted = urllib.parse.quote(name, safe="@")
    data = json.loads(fetch(f"https://registry.npmjs.org/{quoted}/{urllib.parse.quote(version or 'latest')}"))
    return PackageMetadata(
        ecosystem="npm", name=name, version=data.get("version") or version,
        summary=str(data.get("description") or "")[:500],
        keywords=[str(k) for k in (data.get("keywords") or []) if isinstance(k, str)][:30],
        requires=sorted((data.get("dependencies") or {}).keys())[:100],
        description=str(data.get("readme") or "")[:_DESCRIPTION_CAP], source="npm",
    )  # fmt: skip


def lookup(
    ecosystem: Ecosystem,
    name: str,
    version: str | None,
    installed: InstalledPackage | None,
    fetch: Fetch | None,
    cache: ContentHashCache | None = None,
) -> PackageMetadata:
    """Installed metadata first (no network), then the registry (cached), else an empty record."""
    if installed is not None:
        return from_installed(installed)
    empty = PackageMetadata(ecosystem=ecosystem, name=name, version=version, source="none")
    if fetch is None:
        return empty
    key = hash_bytes(f"{ecosystem}:{name}@{version or ''}".encode())
    if cache is not None and (hit := cache.get(key, "registry-metadata", METADATA_VERSION)) is not None:
        return PackageMetadata.model_validate_json(hit)
    try:
        meta = _pypi(name, version, fetch) if ecosystem == "pypi" else _npm(name, version, fetch)
    except (urllib.error.URLError, OSError, ValueError, KeyError, IndexError, TypeError):
        return empty  # offline, unknown name or odd payload: classification falls back to code only
    if cache is not None:
        cache.put(key, "registry-metadata", METADATA_VERSION, meta.model_dump_json())
    return meta
