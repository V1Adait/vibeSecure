"""The TypeScript 7 native compiler, used only as a language server (decided 2026-10-27).

One npm package per platform holds a single executable plus the standard `lib.*.d.ts` files it
reads from beside itself. Pinned by npm's sha512 integrity (tsserver_pins.json), fetched into our
cache directory on first use and checked before anything is unpacked; a mismatch is a hard failure,
as for the scanner binaries. Only regular files are unpacked, with names checked.
"""

import base64
import hashlib
import json
import os
import stat
import tarfile
import tempfile
from importlib import resources
from pathlib import Path, PurePosixPath

from vibesecure.l0.binaries import BinaryError, ChecksumMismatch, DownloadFailed, Fetcher, UnsupportedPlatform, download, platform_key
from vibesecure.schema.evidence import Frozen

MAX_UNPACKED_BYTES = 200_000_000


class PlatformPin(Frozen):
    url: str
    integrity: str  # npm's "sha512-<base64>"
    executable: str  # path inside the package


class TsServerPin(Frozen):
    version: str
    license: str
    platforms: dict[str, PlatformPin]


def load_pin() -> TsServerPin:
    raw = resources.files("vibesecure.l1.resolve").joinpath("tsserver_pins.json").read_text(encoding="utf-8")
    return TsServerPin.model_validate(json.loads(raw))


def _integrity(path: Path) -> str:
    digest = hashlib.sha512()
    with path.open("rb") as f:
        while chunk := f.read(1 << 20):
            digest.update(chunk)
    return "sha512-" + base64.b64encode(digest.digest()).decode()


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as f:
        while chunk := f.read(1 << 20):
            digest.update(chunk)
    return digest.hexdigest()


def _unpack(archive: Path, dest: Path) -> None:
    total = 0
    with tarfile.open(archive, "r:gz") as tar:
        for member in tar.getmembers():
            name = PurePosixPath(member.name.removeprefix("package/"))
            if not member.isfile() or name.is_absolute() or ".." in name.parts or not name.parts:
                continue  # directories, links and anything odd are never created
            total += member.size
            if total > MAX_UNPACKED_BYTES:
                raise DownloadFailed("typescript package is larger than expected")
            src = tar.extractfile(member)
            if src is None:
                continue
            target = dest.joinpath(*name.parts)
            target.parent.mkdir(parents=True, exist_ok=True)
            with src, target.open("wb") as out:
                out.write(src.read())


def ensure_tsserver(cache_dir: Path, fetch: Fetcher = download, pin: TsServerPin | None = None, key: str | None = None) -> Path:
    """Path of the verified TypeScript 7 executable, downloaded on first use."""
    pin = pin or load_pin()
    key = key or platform_key()
    if key not in pin.platforms:
        raise UnsupportedPlatform(f"typescript {pin.version} has no pinned package for {key}")
    plat = pin.platforms[key]
    install = cache_dir / "bin" / "typescript" / pin.version / key
    exe = install.joinpath(*PurePosixPath(plat.executable).parts)
    marker = install / "installed.json"
    if exe.exists() and marker.exists():
        recorded = json.loads(marker.read_text(encoding="utf-8"))
        if recorded.get("integrity") == plat.integrity:
            if _sha256(exe) != recorded.get("executable_sha256"):
                raise ChecksumMismatch("typescript: cached executable changed since it was verified")
            return exe
    install.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=install) as tmp:
        archive = Path(tmp) / "package.tgz"
        fetch(plat.url, archive)
        got = _integrity(archive)
        if got != plat.integrity:
            raise ChecksumMismatch(f"typescript {pin.version} ({key}): downloaded package has integrity {got}, pinned {plat.integrity}")
        try:
            _unpack(archive, install)
        except (tarfile.TarError, OSError) as exc:
            raise BinaryError(f"typescript package could not be unpacked: {exc}") from exc
    if not exe.exists():
        raise BinaryError(f"typescript package has no {plat.executable}")
    os.chmod(exe, exe.stat().st_mode | stat.S_IXUSR)
    marker.write_text(json.dumps({"integrity": plat.integrity, "executable_sha256": _sha256(exe)}), encoding="utf-8")
    return exe
