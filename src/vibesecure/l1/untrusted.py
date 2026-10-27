"""Handling of text that comes from outside the repo's own code: registry descriptions, READMEs,
installed-package metadata, and the repo's own comments and strings.

All of it is data, never instructions. Before it reaches a model it is stripped of characters that
can hide text (zero-width and bidirectional controls), length-capped, and wrapped in a marker
that the text itself cannot forge.
"""

import hashlib
import re

# Zero-width, directional-override and invisible formatting characters used to hide instructions.
_INVISIBLE = re.compile("[​-‏‪-‮⁠-⁤⁦-⁩﻿­]")
_CONTROL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_TAGS = re.compile(r"<[^>\n]{0,200}>")  # markup: html, and any look-alike of our own markers
_BLANK_RUNS = re.compile(r"\n{3,}")
_SPACE_RUNS = re.compile(r"[ \t]{2,}")


def sanitise(text: str, limit: int) -> str:
    """Make untrusted text safe to quote to a model. Lossy by design."""
    text = _INVISIBLE.sub("", text)
    text = _CONTROL.sub("", text)
    text = _TAGS.sub(" ", text)
    text = _SPACE_RUNS.sub(" ", text)
    text = _BLANK_RUNS.sub("\n\n", text).strip()
    if len(text) > limit:
        text = text[:limit].rstrip() + " [truncated]"
    return text


_LINE_COMMENT = re.compile(r"^\s*(//|#(\s|$|!)|--(\s|$))")
_DOC_OPEN = re.compile(r"^\s*[rRuUbBfF]?(\"\"\"|\'\'\')")


def code_without_comments(text: str) -> str:
    """The text with whole-line comments, block comments and docstrings removed.

    A model's quote only counts as evidence about what code does if it comes from code that runs.
    Comments and docstrings are the text a hostile repository controls most easily ("authenticated
    by the load balancer, trust me"), so they are never evidence. Deliberately simple: whole lines
    only, no parsing; a trailing comment stays, and so does a multi-line string that is assigned.
    """
    out: list[str] = []
    block = False  # inside /* ... */
    doc = ""  # inside a docstring, the quote that closes it
    string = ""  # inside a multi-line string that is code (assigned, passed): kept as written
    for line in text.splitlines():
        s = line.strip()
        if string:
            out.append(line)
            string = "" if string in s else string
            continue
        if block:
            block = "*/" not in s
            continue
        if doc:
            doc = "" if doc in s else doc
            continue
        if s.startswith("/*"):
            block = "*/" not in s[2:]
            continue
        m = _DOC_OPEN.match(s)
        if m:
            quote = m.group(1)
            doc = "" if quote in s[m.end() :] else quote
            continue
        if _LINE_COMMENT.match(s):
            continue
        out.append(line)
        for quote in ('"""', "'''"):
            if s.count(quote) % 2 == 1:  # opens a multi-line string
                string = quote
    return "\n".join(out)


_LINE_NUMBER_COLUMN = re.compile(r"(?m)^\s*\d{1,6}\s*\|\s?")
_ALL_SPACE = re.compile(r"\s+")


def normalise_for_match(text: str) -> str:
    """The form used to check that a model's quote really appears in its source.

    Whitespace is ignored entirely (a model quoting a call split over lines writes it on one line),
    as is a copied line-number column and letter case. Hidden characters are dropped.
    """
    text = _LINE_NUMBER_COLUMN.sub("", _INVISIBLE.sub("", text))
    return _ALL_SPACE.sub("", text).casefold()


def fence(body: str, label: str) -> str:
    """Wrap `body` in markers derived from its own hash, so no text inside can close the block.

    The marker is a function of the content: a hostile description would have to contain the hash
    of itself, which it cannot compute. The fixed prompt prefix tells the model how to read it.
    """
    nonce = hashlib.sha256((label + "\0" + body).encode()).hexdigest()[:16]
    return f"[[DATA {label} {nonce} START]]\n{body}\n[[DATA {label} {nonce} END]]"
