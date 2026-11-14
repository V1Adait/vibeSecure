"""Code checks every claim the review makes before anything is reported or refuted.

A finding counts only when its file is inside the repository and its quote is found in that file (a file that holds a
secret is read from its redacted copy, so a quote of the secret itself is never found) (nearest the lines it names; the lines are corrected when the agent was a few off). Each step of its path
and its stated rule are checked the same way and dropped when not found. Anything else is thrown away with the reason,
never guessed at. The id is stable: the check, the file and the quoted code, never a line number.
"""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from typing import Any

from pydantic import BaseModel, ConfigDict, JsonValue, ValidationError, field_validator

from vibesecure.l2 import owasp
from vibesecure.schema.evidence import Evidence, SyntaxSpan
from vibesecure.schema.finding import SEVERITY_RANK, Finding, FixType, Layer, Severity, stable_finding_id

SOURCE = "claude-code-review"
METHOD = "agent-review, quote checked by code"
MAX_QUOTE = 2000
CONFIDENCE_UNREFUTED = 0.6  # checked by code, not yet by the refuter


class _Loose(BaseModel):
    model_config = ConfigDict(extra="ignore")


class Place(_Loose):
    file: str
    line: int = 1
    quote: str
    note: str = ""


class Answer(_Loose):
    title: str
    severity: str
    owasp: list[str] = []
    cwe: list[str] = []
    file: str
    start_line: int = 1
    end_line: int = 0
    quote: str
    why: str = ""
    attack: str = ""
    path: list[Place] = []
    promise: Place | None = None
    fix: str = ""
    fix_type: str = "guidance"
    needs_verification: bool = False

    @field_validator("severity")
    @classmethod
    def _sev(cls, v: str) -> str:
        v = v.strip().lower()
        if v not in ("critical", "high", "medium", "low"):
            raise ValueError("severity must be critical, high, medium or low")
        return v


def _norm(line: str) -> str:
    return " ".join(line.split())


class Repo:
    """The scanned repository, read as text, with the files no agent may quote."""

    def __init__(self, root: Path, denied: list[str], redacted: Path | None = None) -> None:
        self.root = root.resolve()
        self.denied = set(denied)
        self.redacted = redacted.resolve() if redacted else None  # where the blanked copies are; None: files with a secret are refused
        self._text: dict[str, str | None] = {}

    def rel(self, file: str) -> str | None:
        """The repository-relative path, or None when it is outside the repository or holds a secret."""
        raw = file.strip().replace("\\", "/")
        if not raw:
            return None
        p = Path(raw)
        if self.redacted is not None:  # an agent may cite the redacted copy it read: that is the original file
            try:
                copy = (p if p.is_absolute() else self.redacted.parent / raw).resolve().relative_to(self.redacted).as_posix()
                return copy if copy in self.denied else None
            except (ValueError, OSError):
                pass
        try:
            full = (p if p.is_absolute() else self.root / raw).resolve()
            rel = full.relative_to(self.root).as_posix()
        except (ValueError, OSError):
            return None
        if not full.is_file() or (rel in self.denied and self.redacted is None):
            return None
        return rel

    def text(self, rel: str) -> str | None:
        if rel not in self._text:
            source = self.redacted / rel if self.redacted is not None and rel in self.denied else self.root / rel
            try:
                self._text[rel] = source.read_bytes().decode("utf-8", errors="replace")
            except OSError:
                self._text[rel] = None
        return self._text[rel]

    def find(self, rel: str, quote: str, near: int) -> tuple[int, int] | None:
        """(start_line, end_line) of the quote in the file, the match nearest `near`. Blank lines and spacing are ignored;
        the quote's first and last lines may be part of a line."""
        text = self.text(rel)
        wanted = [_norm(q) for q in quote[:MAX_QUOTE].splitlines() if _norm(q)]
        if text is None or not wanted or sum(len(w) for w in wanted) < 6:
            return None
        lines = [(i + 1, _norm(t)) for i, t in enumerate(text.splitlines()) if _norm(t)]
        n, hits = len(wanted), []
        for k in range(len(lines) - n + 1):
            got = [t for _, t in lines[k : k + n]]
            if n == 1:
                ok = wanted[0] in got[0]
            else:
                ok = got[0].endswith(wanted[0]) and got[-1].startswith(wanted[-1]) and got[1:-1] == wanted[1:-1]
            if ok:
                hits.append((lines[k][0], lines[k + n - 1][0]))
        return min(hits, key=lambda h: abs(h[0] - near)) if hits else None

    def span(self, rel: str, start: int, end: int) -> SyntaxSpan:
        """Byte range of whole lines start..end (the agent quotes lines, not syntax nodes)."""
        data = (self.text(rel) or "").encode("utf-8")
        starts = [0] + [m.end() for m in re.finditer(b"\n", data)]
        a = starts[start - 1] if start - 1 < len(starts) else len(data)
        b = starts[end] if end < len(starts) else len(data)
        return SyntaxSpan(node_type="text_range", start_byte=a, end_byte=max(a, b))


def _place(repo: Repo, p: Place) -> dict[str, Any] | None:
    rel = repo.rel(p.file)
    at = repo.find(rel, p.quote, p.line) if rel else None
    if rel is None or at is None:
        return None
    return {"file": rel, "line": at[0], "quote": p.quote.strip()[:400], "note": p.note.strip()[:300]}


def to_finding(repo: Repo, a: Answer) -> tuple[Finding | None, str]:
    """The checked finding, or None and why it was thrown away."""
    rel = repo.rel(a.file)
    if rel is None:
        return None, f"file not in the repository, or it holds a secret: {a.file[:200]}"
    at = repo.find(rel, a.quote, a.start_line)
    if at is None:
        return None, f"quote not found in {rel}"
    names = [i.strip().upper() for i in a.owasp if i.strip().upper() in owasp.ALL]
    ids: list[JsonValue] = list(names)
    cwe = [c.strip().upper() for c in a.cwe if re.fullmatch(r"CWE-\d{1,5}", c.strip().upper())]
    primary = names[0] if names else (cwe[0] if cwe else "general")
    check_id = f"review.{primary.lower()}"
    anchor = hashlib.sha256("\n".join(_norm(q) for q in a.quote.splitlines() if _norm(q)).encode()).hexdigest()[:16]
    path: list[JsonValue] = [p for p in (_place(repo, s) for s in a.path[:12]) if p]
    promise: JsonValue = _place(repo, a.promise) if a.promise else None
    fix_type = a.fix_type.strip().lower() if a.fix_type.strip().lower() in {f.value for f in FixType} else "guidance"
    finding = Finding(
        id=stable_finding_id(check_id, rel, [anchor]), check_id=check_id, layer=Layer.L2, severity=Severity(a.severity),
        confidence=CONFIDENCE_UNREFUTED, title=" ".join(a.title.split())[:160], message=a.why.strip()[:1500], source_tool=SOURCE,
        evidence=Evidence(file=rel, start_line=at[0], end_line=at[1], span=repo.span(rel, *at), extraction_method=METHOD),
        node_ids=[anchor], fix_type=FixType(fix_type), needs_verification=a.needs_verification, category="security", cwe=cwe,
        attrs={"owasp": ids, "quote": a.quote.strip()[:MAX_QUOTE], "attack": a.attack.strip()[:800], "fix": a.fix.strip()[:800],
               "path": path, "path_dropped": len(a.path[:12]) - len(path), "promise": promise},
    )  # fmt: skip
    return finding, ""


def load(folder: Path, repo: Repo) -> tuple[list[Finding], list[dict[str, str]]]:
    """Every answer file in the folder, checked: (findings, rejected with reasons)."""
    found: list[Finding] = []
    rejected: list[dict[str, str]] = []
    for path in sorted(folder.glob("*.json")):
        try:
            items = json.loads(path.read_text(encoding="utf-8")).get("findings")
        except (OSError, ValueError, AttributeError):
            rejected.append({"file": path.name, "reason": "not a JSON answer file"})
            continue
        for raw in items if isinstance(items, list) else []:
            try:
                answer = Answer.model_validate(raw)
            except ValidationError as exc:
                rejected.append({"file": path.name, "reason": f"not a finding: {exc.errors()[0].get('msg', '')}"[:300]})
                continue
            finding, why = to_finding(repo, answer)
            if finding is None:
                rejected.append({"file": path.name, "title": answer.title[:160], "reason": why})
            else:
                found.append(finding)
    return merge(found), rejected


def merge(findings: list[Finding]) -> list[Finding]:
    """One finding per issue: the same id, or the same category on overlapping lines of a file, is one (the worse kept)."""
    kept: list[Finding] = []
    for f in sorted(findings, key=lambda f: (-SEVERITY_RANK[f.severity], f.evidence.file, f.evidence.start_line)):
        same = next((k for k in kept if k.id == f.id or (k.check_id == f.check_id and k.evidence.file == f.evidence.file
                     and k.evidence.start_line <= f.evidence.end_line and f.evidence.start_line <= k.evidence.end_line)), None)  # fmt: skip
        if same is None:
            kept.append(f)
            continue
        ids = sorted({*_ids(same), *_ids(f)}, key=list(owasp.ALL).index)
        kept[kept.index(same)] = same.model_copy(update={"cwe": sorted({*same.cwe, *f.cwe}), "attrs": {**same.attrs, "owasp": ids}})
    return kept


def _ids(f: Finding) -> list[str]:
    v = f.attrs.get("owasp")
    return [str(x) for x in v] if isinstance(v, list) else []
