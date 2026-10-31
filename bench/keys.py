"""`bench keys`: the functions a fix commit changed, from the pre-fix and fix source trees.

No diff parser: both trees are unpacked by `bench fetch`, files whose bytes differ are compared
line by line with `difflib`, and each changed line of the pre-fix file is mapped to the innermost
function or class around it (our tree-sitter structure code). A change only at module level gives
`path::<module>`. Test files are left out: fixes usually add tests, and tests are not the bug.
"""

import difflib
import re
from pathlib import Path

from vibesecure.l1.parse import language_for, parse_source
from vibesecure.l1.resolve.structure import Definition, python_structure
from vibesecure.l1.resolve.structure_js import js_structure

_TEST = re.compile(r"(^|/)(tests?|__tests__|testing)/|(^|/)test_[^/]*\.py$|_test\.py$|\.(test|spec)\.[jt]sx?$|(^|/)conftest\.py$")


def is_test(path: str) -> bool:
    return bool(_TEST.search(path))


def definitions(path: str, source: bytes) -> list[Definition]:
    pf = parse_source(path, source)
    if pf is None:
        return []
    fs = python_structure(pf) if pf.language == "python" else js_structure(pf)
    return [d for d in fs.definitions if d.kind in ("function", "class")]


def enclosing(defs: list[Definition], line: int) -> Definition | None:
    """The innermost function or class whose lines include `line` (1-based)."""
    best: Definition | None = None
    for d in defs:
        if d.start_line <= line <= d.end_line and (best is None or d.end_line - d.start_line < best.end_line - best.start_line):
            best = d
    return best


def changes(before: list[bytes], after: list[bytes]) -> tuple[set[int], dict[int, list[bytes]]]:
    """Lines of `before` (1-based) that were replaced or deleted, and insertions: {n: new lines}
    where n means the lines went in after line n (0 means before the first line)."""
    touched: set[int] = set()
    inserts: dict[int, list[bytes]] = {}
    for tag, i1, i2, j1, j2 in difflib.SequenceMatcher(a=before, b=after, autojunk=False).get_opcodes():
        # blank lines carry no code: a blank line removed between two functions changes neither
        if tag in ("replace", "delete"):
            touched.update(n + 1 for n in range(i1, i2) if before[n].strip())
            if tag == "replace" and not any(before[n].strip() for n in range(i1, i2)) and any(x.strip() for x in after[j1:j2]):
                inserts.setdefault(i1, []).extend(after[j1:j2])  # blank lines replaced by code: an insertion
        elif tag == "insert" and any(x.strip() for x in after[j1:j2]):
            inserts.setdefault(i1, []).extend(after[j1:j2])
    return touched, inserts


def _indent(line: bytes) -> int:
    return len(line) - len(line.lstrip())


def _around(defs: list[Definition], after_line: int, new: list[bytes], before: list[bytes]) -> Definition | None:
    """The innermost definition the inserted lines land in. Inside means the lines on both sides
    belong to it, or the insertion follows its last line and is indented deeper than its first
    line (a statement added at the end of a body). New lines between two functions belong to neither."""
    first = next((x for x in new if x.strip()), b"")
    best: Definition | None = None
    for d in defs:
        if not d.start_line <= after_line <= d.end_line:
            continue
        inside = after_line + 1 <= d.end_line or (bool(first) and _indent(first) > _indent(before[d.start_line - 1]))
        if inside and (best is None or d.end_line - d.start_line < best.end_line - best.start_line):
            best = d
    return best


def _files(root: Path) -> dict[str, Path]:
    return {p.relative_to(root).as_posix(): p for p in root.rglob("*") if p.is_file() and not p.is_symlink()}


def changed_functions(pre: Path, fix: Path) -> list[str]:
    pre_files, fix_files = _files(pre), _files(fix)
    out: set[str] = set()
    for rel, p in sorted(pre_files.items()):
        if language_for(rel) is None or is_test(rel):
            continue
        before = p.read_bytes()
        q = fix_files.get(rel)
        after = q.read_bytes() if q is not None else b""
        if before == after:
            continue
        defs = definitions(rel, before)
        lines = before.splitlines()
        touched, inserts = changes(lines, after.splitlines())
        found = [enclosing(defs, line) for line in sorted(touched)] + [_around(defs, n, new, lines) for n, new in sorted(inserts.items())]
        out.update(d.id if d is not None else f"{rel}::<module>" for d in found)
    # a file new in the fix has no pre-fix code, so it is not a location in the scanned tree
    return sorted(out)
