"""Jupyter notebooks (.ipynb) as Python source, for the inventory only.

A notebook is JSON; its code cells are Python. Reading them gives the imports and use sites that
decide which packages the repo really uses. The result is not a file anyone can quote by line or
byte, so inventory entries from a notebook carry file-level positions (see inventory.py) and the
call graph and flow stages skip notebooks. Nothing here runs a cell.
"""

import json

NOTEBOOK_SUFFIX = ".ipynb"


def _source(cell: dict[object, object]) -> str:
    source = cell.get("source", "")
    if isinstance(source, list):
        return "".join(part for part in source if isinstance(part, str))
    return source if isinstance(source, str) else ""


def _is_python(notebook: dict[object, object]) -> bool:
    """Python unless the notebook says otherwise (R, Julia, ... kernels hold code we do not parse)."""
    meta = notebook.get("metadata")
    if not isinstance(meta, dict):
        return True
    for key in ("language_info", "kernelspec"):
        info = meta.get(key)
        if isinstance(info, dict):
            language = info.get("name") if key == "language_info" else info.get("language")
            if isinstance(language, str):
                return language.casefold().startswith("python")
    return True


def notebook_python(data: bytes) -> bytes | None:
    """The notebook's Python code cells joined into one source, or None when it is not a Python
    notebook or not valid notebook JSON.

    IPython lines that are not Python (`%matplotlib inline`, `!pip install x`) become `pass` so the
    rest parses; a cell starting with `%%` (a cell magic such as `%%bash`) is left out whole.
    """
    try:
        notebook = json.loads(data)
    except ValueError:
        return None
    if not isinstance(notebook, dict) or not _is_python(notebook):
        return None
    cells = notebook.get("cells")
    if not isinstance(cells, list):  # nbformat 3 keeps cells under worksheets; too old to matter
        return None
    chunks: list[str] = []
    for cell in cells:
        if not isinstance(cell, dict) or cell.get("cell_type") != "code":
            continue
        text = _source(cell)
        if text.lstrip().startswith("%%"):
            continue
        lines = []
        for line in text.splitlines():
            stripped = line.lstrip()
            lines.append(line[: len(line) - len(stripped)] + "pass" if stripped.startswith(("%", "!")) else line)
        chunks.append("\n".join(lines))
    return "\n\n".join(chunks).encode("utf-8")
