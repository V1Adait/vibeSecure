"""Minified and bundled code is recognised, and slices cut long lines."""

from pathlib import Path

from vibesecure.l1.inventory import looks_generated
from vibesecure.l1.slices import build_slice


def test_minified_and_bundled_code_is_recognised() -> None:
    assert looks_generated(b"var a=1;" * 2000)  # one 16 KB line
    assert looks_generated(b"\n".join([b"x" * 400] * 20))  # long lines throughout
    assert not looks_generated(b"\n".join([b"const a = 1;  // ordinary code"] * 400))


def test_slices_cut_long_lines(tmp_path: Path) -> None:
    (tmp_path / "a.js").write_text("short\n" + "y" * 5000 + "\nend\n", encoding="utf-8")
    sl = build_slice(tmp_path, "a.js", 2, 2)
    assert sl is not None and max(len(line) for line in sl.text.splitlines()) < 500 and "[line cut]" in sl.text
