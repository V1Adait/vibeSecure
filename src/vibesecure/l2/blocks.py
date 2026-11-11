"""The code a review item shows, as labelled blocks, and the check that a quote really is in it.

A block is (label, file, first line, last line, what it is). An item's blocks are rendered once,
numbered and with anything Gitleaks flagged removed; the same rendering gives, per label, each
line's code without comments, which is what a quote is compared against. A comment is never
evidence.
"""

import re
from pathlib import Path

from vibesecure.l1.slices import RedactMap, build_slice
from vibesecure.l1.untrusted import code_without_comments, normalise_for_match

Block = tuple[str, str, int, int, str]  # (label, file, first line, last line, what it is)
Lines = dict[str, list[tuple[int, str]]]  # label -> (line number, the line's code without comments)
MAX_BLOCK_LINES = 120  # a block is never cut shorter than the review asked for (l2/assumptions.py BLOCK_LINES)
_TEST_FILE = re.compile(r"(^|/)(tests?|__tests__|spec|specs|e2e|fixtures?)/|(^|/)test_[^/]*$|_test\.[a-z]+$|\.(test|spec)\.[a-z]+$|(^|/)conftest\.py$")


def is_test_file(file: str) -> bool:
    return bool(_TEST_FILE.search(file.replace("\\", "/")))


def render_blocks(root: Path, blocks: tuple[Block, ...], redact: RedactMap | None) -> tuple[str, Lines]:
    """(the labelled, numbered blocks an item shows; per label, each line's number and its code without comments)."""
    shown: list[str] = []
    lines: Lines = {}
    for label, file, first, last, what in blocks:
        sl = build_slice(root, file, first, last, redact, context=0, max_lines=MAX_BLOCK_LINES)
        if sl is None:
            continue
        shown.append(f"{label} | {what} | {file}:{sl.start_line}-{sl.end_line}\n{sl.numbered}")
        lines[label] = [(sl.start_line + i, code_without_comments(line)) for i, line in enumerate(sl.text.splitlines())]
    return "\n\n".join(shown), lines


def found_in(quote: str, rows: list[tuple[int, str]], min_len: int) -> int | None:
    """The line a quote is on (one line, or text that wraps across lines)."""
    q = normalise_for_match(quote)
    if len(quote.strip()) < min_len or not q:
        return None
    for line, text in rows:
        if q in normalise_for_match(text):
            return line
    joined = normalise_for_match(" ".join(t for _, t in rows))
    return rows[0][0] if rows and q in joined else None


__all__ = ["Block", "Lines", "found_in", "is_test_file", "render_blocks"]
