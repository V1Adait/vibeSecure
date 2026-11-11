"""Code slices for models: small, numbered, with secrets removed. Never whole files."""

from pathlib import Path

from vibesecure.l1.usage import UseSite
from vibesecure.schema.evidence import Frozen

REDACTED = "<redacted: a secret was detected on this line>"
_MAX_LINES = 40
_MAX_LINE_CHARS = 400  # a minified or hostile line must not fill a prompt
_CUT = " [line cut]"


class Slice(Frozen):
    file: str
    start_line: int
    end_line: int
    text: str  # the code exactly as in the file (after redaction), one line per file line
    numbered: str  # the same lines prefixed with their line numbers, for the model to read


RedactMap = dict[str, set[int]]  # file -> line numbers that Gitleaks flagged


def redaction_map(findings: list[tuple[str, int, int]]) -> RedactMap:
    out: RedactMap = {}
    for file, start, end in findings:
        out.setdefault(file, set()).update(range(start, end + 1))
    return out


def build_slice(
    root: Path,
    file: str,
    first: int,
    last: int,
    redact: RedactMap | None = None,
    context: int = 3,
    max_lines: int = _MAX_LINES,
) -> Slice | None:
    if file.casefold().endswith(".ipynb"):
        return None  # JSON, and its use sites are file-level: a slice would be notebook metadata
    try:
        lines = (root / file).read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return None
    start = max(1, first - context)
    end = min(len(lines), last + context)
    if end - start + 1 > max_lines:
        end = start + max_lines - 1
    flagged = (redact or {}).get(file, set())
    kept = [REDACTED if n in flagged else _cap(lines[n - 1]) for n in range(start, end + 1)]
    numbered = "\n".join(f"{start + i:>5} | {line}" for i, line in enumerate(kept))
    return Slice(file=file, start_line=start, end_line=end, text="\n".join(kept), numbered=numbered)


def _cap(line: str) -> str:
    return line if len(line) <= _MAX_LINE_CHARS else line[:_MAX_LINE_CHARS] + _CUT


def use_site_slice(root: Path, use: UseSite, redact: RedactMap | None = None) -> Slice | None:
    return build_slice(root, use.file, use.start_line, use.end_line, redact)
