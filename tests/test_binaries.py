import hashlib
import io
import tarfile
import zipfile
from pathlib import Path

import pytest

from vibesecure.l0.binaries import (
    ChecksumMismatch,
    DownloadFailed,
    PlatformPin,
    ToolPin,
    UnsupportedPlatform,
    ensure_binary,
    load_pins,
    platform_key,
)

KEY = "linux-x86_64"


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _pins(blob: bytes, archive: str, binary: str = "tool") -> dict[str, ToolPin]:
    plat = PlatformPin(
        url="https://example.invalid/tool", sha256=_sha(blob), archive=archive, binary=binary  # type: ignore[arg-type]
    )
    return {"tool": ToolPin(version="1.0.0", license="MIT", platforms={KEY: plat})}


def _fetcher(blob: bytes, calls: list[str]):  # type: ignore[no-untyped-def]
    def fetch(url: str, dest: Path) -> None:
        calls.append(url)
        dest.write_bytes(blob)

    return fetch


def test_raw_binary_installs_and_is_cached(tmp_path: Path) -> None:
    blob = b"#!/bin/sh\necho hi\n"
    calls: list[str] = []
    path = ensure_binary("tool", tmp_path, _fetcher(blob, calls), _pins(blob, "none"), KEY)
    assert path.read_bytes() == blob
    again = ensure_binary("tool", tmp_path, _fetcher(blob, calls), _pins(blob, "none"), KEY)
    assert again == path
    assert len(calls) == 1  # second call used the cache, no download


def test_checksum_mismatch_is_hard_failure_and_installs_nothing(tmp_path: Path) -> None:
    pins = _pins(b"expected", "none")
    with pytest.raises(ChecksumMismatch):
        ensure_binary("tool", tmp_path, _fetcher(b"tampered", []), pins, KEY)
    install_dir = tmp_path / "bin" / "tool" / "1.0.0" / KEY
    assert not (install_dir / "tool").exists()
    assert not (install_dir / "installed.json").exists()


def test_cached_binary_modified_after_install_is_hard_failure(tmp_path: Path) -> None:
    blob = b"good"
    path = ensure_binary("tool", tmp_path, _fetcher(blob, []), _pins(blob, "none"), KEY)
    path.write_bytes(b"swapped by something else")
    with pytest.raises(ChecksumMismatch):
        ensure_binary("tool", tmp_path, _fetcher(blob, []), _pins(blob, "none"), KEY)


def test_zip_member_extracted_only(tmp_path: Path) -> None:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("tool", b"binary-bytes")
        z.writestr("../evil.txt", b"x")
    blob = buf.getvalue()
    path = ensure_binary("tool", tmp_path, _fetcher(blob, []), _pins(blob, "zip"), KEY)
    assert path.read_bytes() == b"binary-bytes"
    assert not (tmp_path / "evil.txt").exists()
    assert not (tmp_path / "bin" / "evil.txt").exists()


def test_tar_gz_member_extracted_only(tmp_path: Path) -> None:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as t:
        for name, data in (("tool", b"tar-bytes"), ("../evil.txt", b"x")):
            info = tarfile.TarInfo(name)
            info.size = len(data)
            t.addfile(info, io.BytesIO(data))
    blob = buf.getvalue()
    path = ensure_binary("tool", tmp_path, _fetcher(blob, []), _pins(blob, "tar.gz"), KEY)
    assert path.read_bytes() == b"tar-bytes"
    assert not (tmp_path / "evil.txt").exists()


def test_missing_platform_and_tool_are_unsupported(tmp_path: Path) -> None:
    pins = _pins(b"x", "none")
    with pytest.raises(UnsupportedPlatform):
        ensure_binary("tool", tmp_path, _fetcher(b"x", []), pins, "windows-aarch64")
    with pytest.raises(UnsupportedPlatform):
        ensure_binary("nope", tmp_path, _fetcher(b"x", []), pins, KEY)


def test_download_failure_propagates(tmp_path: Path) -> None:
    def broken(url: str, dest: Path) -> None:
        raise DownloadFailed("no network")

    with pytest.raises(DownloadFailed):
        ensure_binary("tool", tmp_path, broken, _pins(b"x", "none"), KEY)


def test_real_pin_file_is_well_formed() -> None:
    pins = load_pins()
    assert set(pins) == {
        "opengrep", "gitleaks", "osv-scanner", "grype", "trivy", "zizmor", "actionlint"
    }
    for tool, pin in pins.items():
        assert pin.platforms, tool
        for key, plat in pin.platforms.items():
            assert len(plat.sha256) == 64 and set(plat.sha256) <= set("0123456789abcdef"), (tool, key)
            assert plat.url.startswith("https://github.com/"), (tool, key)


def test_platform_key_shape() -> None:
    os_name, arch = platform_key().split("-")
    assert os_name in {"windows", "linux", "darwin"} and arch in {"x86_64", "aarch64"}
