from pathlib import Path

import pytest

from vibesecure.cache.content_hash_cache import ContentHashCache, hash_bytes, hash_file
from vibesecure.cli.main import main
from vibesecure.model.adapter import (
    ModelRequest,
    ModelResponse,
    ModelUnavailable,
    RecordedAdapter,
    UnavailableAdapter,
    request_key,
)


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


def test_model_adapters() -> None:
    req = ModelRequest(kind="residue", prefix="P", code_slice="code")
    with pytest.raises(ModelUnavailable):
        UnavailableAdapter().complete(req)
    resp = ModelResponse(raw_json="{}")
    adapter = RecordedAdapter({request_key(req): resp})
    assert adapter.complete(req) == resp
    with pytest.raises(ModelUnavailable):
        adapter.complete(ModelRequest(kind="residue", prefix="P", code_slice="other"))


def test_scan_refuses_output_inside_target(tmp_path: Path) -> None:
    target = tmp_path / "repo"
    target.mkdir()
    assert main(["scan", str(target), "--out", str(target / ".out")]) == 2
    assert not (target / ".out").exists()


def test_scan_writes_only_to_out_dir(tmp_path: Path) -> None:
    target = tmp_path / "repo"
    target.mkdir()
    (target / "a.txt").write_text("x")
    out = tmp_path / "out"
    assert main(["scan", str(target), "--out", str(out)]) == 0
    assert (out / "graph.db").exists()
    assert [p.name for p in target.iterdir()] == ["a.txt"]


def test_scan_rejects_missing_target(tmp_path: Path) -> None:
    assert main(["scan", str(tmp_path / "nope"), "--out", str(tmp_path / "o")]) == 2
