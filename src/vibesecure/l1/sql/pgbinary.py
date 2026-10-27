"""pglast, fetched pinned and run only in a separate process (approved 2026-10-23).

pglast is GPL-3.0-or-later, so it is never imported, vendored or linked here. The pinned wheel for
this platform (Python 3.14) is downloaded from PyPI into our cache directory on first use, checked
against its pinned SHA-256 before anything is unpacked (a mismatch is a hard failure, as for the
scanner binaries), and unpacked there. `pgparse.py` then runs it in a worker process with JSON in
and out.
"""

import hashlib
import json
import tempfile
import zipfile
from importlib import resources
from pathlib import Path, PurePosixPath

from vibesecure.l0.binaries import BinaryError, ChecksumMismatch, DownloadFailed, Fetcher, UnsupportedPlatform, download, platform_key
from vibesecure.schema.evidence import Frozen

MAX_UNPACKED_BYTES = 60_000_000


class WheelPin(Frozen):
    url: str
    sha256: str
    size: int


class PglastPin(Frozen):
    version: str
    license: str
    python: str  # the wheel's interpreter tag
    platforms: dict[str, WheelPin]


def load_pin() -> PglastPin:
    raw = resources.files("vibesecure.l1.sql").joinpath("pglast_pins.json").read_text(encoding="utf-8")
    return PglastPin.model_validate(json.loads(raw))


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as f:
        while chunk := f.read(1 << 20):
            digest.update(chunk)
    return digest.hexdigest()


def _unpack(wheel: Path, dest: Path) -> None:
    total = 0
    with zipfile.ZipFile(wheel) as z:
        for info in z.infolist():
            name = PurePosixPath(info.filename)
            if info.is_dir() or name.is_absolute() or ".." in name.parts or not name.parts:
                continue
            total += info.file_size
            if total > MAX_UNPACKED_BYTES:
                raise DownloadFailed("pglast wheel is larger than expected")
            target = dest.joinpath(*name.parts)
            target.parent.mkdir(parents=True, exist_ok=True)
            with z.open(info) as src, target.open("wb") as out:
                out.write(src.read())


def ensure_pglast(cache_dir: Path, fetch: Fetcher = download, pin: PglastPin | None = None, key: str | None = None) -> Path:
    """Directory holding the verified `pglast` package (to be put on a worker's sys.path)."""
    pin = pin or load_pin()
    key = key or platform_key()
    if key not in pin.platforms:
        raise UnsupportedPlatform(f"pglast {pin.version} has no pinned wheel for {key}")
    plat = pin.platforms[key]
    install = cache_dir / "bin" / "pglast" / pin.version / key
    marker = install / "installed.json"
    if marker.exists():
        recorded = json.loads(marker.read_text(encoding="utf-8"))
        if recorded.get("wheel_sha256") == plat.sha256:
            ext = install / recorded["extension"]
            if not ext.exists() or _sha256(ext) != recorded.get("extension_sha256"):
                raise ChecksumMismatch("pglast: the installed extension changed since it was verified")
            return install
    install.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=install) as tmp:
        wheel = Path(tmp) / "pglast.whl"
        fetch(plat.url, wheel)
        got = _sha256(wheel)
        if got != plat.sha256:
            raise ChecksumMismatch(f"pglast {pin.version} ({key}): downloaded wheel has sha256 {got}, pinned {plat.sha256}")
        try:
            _unpack(wheel, install)
        except (zipfile.BadZipFile, OSError) as exc:
            raise BinaryError(f"pglast wheel could not be unpacked: {exc}") from exc
    extensions = sorted((install / "pglast").glob("parser.*"))
    extension = next((p for p in extensions if p.suffix in (".pyd", ".so")), None)
    if extension is None:
        raise BinaryError("pglast wheel has no compiled parser")
    marker.write_text(json.dumps({"wheel_sha256": plat.sha256, "extension": extension.relative_to(install).as_posix(),
                                  "extension_sha256": _sha256(extension)}), encoding="utf-8")  # fmt: skip
    return install
