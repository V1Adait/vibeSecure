import json
from pathlib import Path

from vibesecure.cache.content_hash_cache import ContentHashCache, hash_bytes, hash_file
from vibesecure.cli.main import EXIT_INCOMPLETE, EXIT_USAGE, scan
from vibesecure.l0.binaries import DownloadFailed


def test_cache_hit_miss_and_version(tmp_path: Path) -> None:
    cache = ContentHashCache(tmp_path / "c")
    h = hash_bytes(b"x")
    assert cache.get(h, "nextjs", "1") is None
    cache.put(h, "nextjs", "1", "{}")
    assert cache.get(h, "nextjs", "1") == "{}"
    assert cache.get(h, "nextjs", "2") is None
    assert cache.get(hash_bytes(b"y"), "nextjs", "1") is None
    cache.close()


def test_hash_file_matches_hash_bytes(tmp_path: Path) -> None:
    f = tmp_path / "f.txt"
    f.write_bytes(b"hello")
    assert hash_file(f) == hash_bytes(b"hello")


def _no_network(url: str, dest: Path) -> None:
    raise DownloadFailed("network disabled in tests")


def test_scan_refuses_output_inside_target(tmp_path: Path) -> None:
    target = tmp_path / "repo"
    target.mkdir()
    code = scan(target, target / ".out", cache_dir=tmp_path / "cache", fetch=_no_network, draw_map=False, review=False)
    assert code == EXIT_USAGE
    assert not (target / ".out").exists()


def test_scan_writes_only_to_out_dir_and_reports_incomplete(tmp_path: Path) -> None:
    target = tmp_path / "repo"
    target.mkdir()
    (target / "a.txt").write_text("x")
    out = tmp_path / "out"
    code = scan(target, out, cache_dir=tmp_path / "cache", fetch=_no_network, draw_map=False, review=False)
    assert code == EXIT_INCOMPLETE  # no tool could run, so the scan must not look clean
    assert (out / "report.json").exists() and (out / ".cache" / "scan.json").exists() and (out / "map-task.json").exists()  # the map's first task is written
    assert [p.name for p in target.iterdir()] == ["a.txt"]
    assert set(json.loads((out / "snapshot.json").read_text(encoding="utf-8"))["files"]) == {"a.txt"}


def test_scan_rejects_missing_target(tmp_path: Path) -> None:
    code = scan(tmp_path / "nope", tmp_path / "o", cache_dir=tmp_path / "c", fetch=_no_network, draw_map=False, review=False)
    assert code == EXIT_USAGE
