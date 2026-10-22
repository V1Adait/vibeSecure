"""Download, verify and cache the pinned L0 scanner binaries.

Policy (locked): pinned versions, pinned SHA-256, cached locally. A checksum mismatch is a hard
failure, never a warning. Tests inject a fake fetcher, so they never touch the network.
"""

import hashlib
import json
import os
import platform
import stat
import tarfile
import tempfile
import urllib.request
import zipfile
from collections.abc import Callable
from importlib import resources
from pathlib import Path
from typing import Literal

from vibesecure.schema.evidence import Frozen

# Streams `url` into the file at `dest`. Replaced in tests.
Fetcher = Callable[[str, Path], None]


class BinaryError(RuntimeError):
    """Base class: the tool cannot be used on this run."""


class UnsupportedPlatform(BinaryError):
    pass


class DownloadFailed(BinaryError):
    pass


class ChecksumMismatch(BinaryError):
    """Hard failure: the downloaded or installed bytes differ from the pinned checksum."""


class PlatformPin(Frozen):
    url: str
    sha256: str
    archive: Literal["none", "zip", "tar.gz"]
    binary: str


class ToolPin(Frozen):
    version: str
    license: str
    platforms: dict[str, PlatformPin]


def load_pins() -> dict[str, ToolPin]:
    raw = resources.files("vibesecure.l0").joinpath("pins.json").read_text(encoding="utf-8")
    return {name: ToolPin.model_validate(p) for name, p in json.loads(raw).items()}


def platform_key() -> str:
    system = {"Windows": "windows", "Linux": "linux", "Darwin": "darwin"}.get(platform.system())
    machine = platform.machine().lower()
    arch = {"amd64": "x86_64", "x86_64": "x86_64", "arm64": "aarch64", "aarch64": "aarch64"}.get(
        machine
    )
    if system is None or arch is None:
        raise UnsupportedPlatform(f"unsupported platform: {platform.system()} {platform.machine()}")
    return f"{system}-{arch}"


def download(url: str, dest: Path) -> None:
    """Stream a pinned https URL to disk. Only called with URLs from pins.json."""
    if not url.startswith("https://"):
        raise DownloadFailed(f"refusing non-https url: {url}")
    try:
        with urllib.request.urlopen(url, timeout=120) as resp, dest.open("wb") as out:  # noqa: S310
            while chunk := resp.read(1 << 20):
                out.write(chunk)
    except OSError as exc:
        raise DownloadFailed(f"download failed for {url}: {exc}") from exc


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as f:
        while chunk := f.read(1 << 20):
            digest.update(chunk)
    return digest.hexdigest()


def _extract_member(archive: Path, kind: str, member: str, dest: Path) -> None:
    """Copy exactly one named file out of the archive. Never extractall: archive paths are untrusted."""
    if kind == "zip":
        with zipfile.ZipFile(archive) as z, z.open(member) as src, dest.open("wb") as out:
            out.write(src.read())
        return
    with tarfile.open(archive, "r:gz") as t:
        extracted = t.extractfile(member)
        if extracted is None:
            raise DownloadFailed(f"{member} is not a regular file in the archive")
        with extracted, dest.open("wb") as out:
            out.write(extracted.read())


def ensure_binary(
    tool: str,
    cache_dir: Path,
    fetch: Fetcher = download,
    pins: dict[str, ToolPin] | None = None,
    key: str | None = None,
) -> Path:
    """Return the path of the verified binary for `tool`, downloading it on first use."""
    pins = pins if pins is not None else load_pins()
    key = key or platform_key()
    if tool not in pins:
        raise UnsupportedPlatform(f"no pin for tool {tool}")
    pin = pins[tool]
    if key not in pin.platforms:
        raise UnsupportedPlatform(f"{tool} {pin.version} has no pinned binary for {key}")
    plat = pin.platforms[key]

    install_dir = cache_dir / "bin" / tool / pin.version / key
    binary_path = install_dir / Path(plat.binary).name
    marker = install_dir / "installed.json"

    if binary_path.exists() and marker.exists():
        recorded = json.loads(marker.read_text(encoding="utf-8"))
        if recorded.get("archive_sha256") == plat.sha256:
            if _sha256(binary_path) != recorded.get("binary_sha256"):
                raise ChecksumMismatch(f"{tool}: cached binary changed since it was verified")
            return binary_path
        # The pin changed (new version of this pin file): reinstall below.

    install_dir.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=install_dir) as tmp:
        download_path = Path(tmp) / "download"
        fetch(plat.url, download_path)
        actual = _sha256(download_path)
        if actual != plat.sha256:
            raise ChecksumMismatch(
                f"{tool}: sha256 mismatch for {plat.url}: expected {plat.sha256}, got {actual}"
            )
        if plat.archive == "none":
            download_path.replace(binary_path)
        else:
            _extract_member(download_path, plat.archive, plat.binary, binary_path)
    if os.name != "nt":
        binary_path.chmod(binary_path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    marker.write_text(
        json.dumps({"archive_sha256": plat.sha256, "binary_sha256": _sha256(binary_path)}),
        encoding="utf-8",
    )
    return binary_path
