import json
from pathlib import Path

from vibesecure.cache.content_hash_cache import ContentHashCache
from vibesecure.l0.coverage import list_files
from vibesecure.l1.inventory import PackageState, build_inventory
from vibesecure.l1.notebooks import notebook_python
from vibesecure.l1.registry_check import CHECK_MISSING, check_registry
from vibesecure.l1.slices import build_slice, use_site_slice
from vibesecure.l1.usage import UseSite
from tests.test_registry_check import Registry


def notebook(cells: list[tuple[str, str]], language: str = "python") -> str:
    return json.dumps(
        {
            "cells": [{"cell_type": kind, "source": src.splitlines(keepends=True), "metadata": {}} for kind, src in cells],
            "metadata": {"kernelspec": {"language": language, "name": "kernel"}},
            "nbformat": 4,
            "nbformat_minor": 5,
        }
    )


def repo(tmp_path: Path, name: str, text: str) -> Path:
    (tmp_path / "pyproject.toml").write_text('[project]\nname="x"\ndependencies=["openai", "pandas"]\n', encoding="utf-8")
    (tmp_path / name).write_text(text, encoding="utf-8")
    return tmp_path


CELLS = [
    ("markdown", "# import fake_markdown_pkg\n"),
    ("code", "%matplotlib inline\n!pip install openai\nimport pandas as pd\nfrom openai import OpenAI\n"),
    ("code", "%%bash\nimport not_python_at_all\n"),
    ("code", "client = OpenAI()\nreply = client.chat.completions.create(model='m')\n"),
]


def test_code_cells_become_python_and_magics_do_not_break_parsing() -> None:
    python = notebook_python(notebook(CELLS).encode())
    assert python is not None
    text = python.decode()
    assert "from openai import OpenAI" in text and "client = OpenAI()" in text
    assert "fake_markdown_pkg" not in text and "not_python_at_all" not in text
    compile(text, "nb", "exec")  # the joined cells are valid Python


def test_notebook_imports_and_uses_reach_the_inventory_at_file_level(tmp_path: Path) -> None:
    root = repo(tmp_path, "analysis.ipynb", notebook(CELLS))
    inv = build_inventory(root, list_files(root))
    by = {p.key: p for p in inv.packages}
    assert by["pypi:openai"].state == PackageState.USED
    assert by["pypi:pandas"].state == PackageState.IMPORTED_UNUSED
    assert "pypi:fake-markdown-pkg" not in by and "pypi:not-python-at-all" not in by
    assert inv.notebook_files == ["analysis.ipynb"]
    # No line or byte is claimed: the Python is derived text, not the file's bytes.
    mine = [r.imp for r in inv.imports] + list(inv.uses)
    assert mine and all((x.file, x.start_line, x.start_byte, x.end_byte) == ("analysis.ipynb", 1, 0, 0) for x in mine)


def test_notebook_result_is_cached_and_stable(tmp_path: Path) -> None:
    root = repo(tmp_path, "analysis.ipynb", notebook(CELLS))
    cache = ContentHashCache(tmp_path / ".cache")
    first = build_inventory(root, list_files(root), cache)
    second = build_inventory(root, list_files(root), cache)
    assert first.model_dump() == second.model_dump()


def test_notebooks_in_other_languages_or_broken_json_are_reported_not_guessed(tmp_path: Path) -> None:
    root = repo(tmp_path, "r.ipynb", notebook([("code", "library(dplyr)\n")], language="R"))
    (root / "broken.ipynb").write_text("{not json", encoding="utf-8")
    inv = build_inventory(root, list_files(root))
    assert inv.notebook_files == []
    assert sum("notebook not read" in w for w in inv.warnings) == 2


def test_a_notebook_use_site_is_never_sliced_for_a_model(tmp_path: Path) -> None:
    root = repo(tmp_path, "analysis.ipynb", notebook(CELLS))
    assert build_slice(root, "analysis.ipynb", 1, 1) is None
    inv = build_inventory(root, list_files(root))
    use: UseSite = inv.uses[0]
    assert use_site_slice(root, use) is None


def test_an_invented_package_imported_only_in_a_notebook_is_a_file_level_finding(tmp_path: Path) -> None:
    root = repo(tmp_path, "nb.ipynb", notebook([("code", "import totally_madeup_pkg\n")]))
    files = list_files(root)
    result = check_registry(root, files, build_inventory(root, files), Registry())
    f = next(f for f in result.findings if f.check_id == CHECK_MISSING and f.attrs["package"] == "totally-madeup-pkg")
    assert f.evidence.file == "nb.ipynb" and f.evidence.start_line == 1
    assert f.evidence.span is not None and f.evidence.span.node_type == "file_level"
