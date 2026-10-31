"""Reported claims from a scan's output folder, in one shape for every scan mode.

- core: `core-report.json`, the surviving claims (hold or unclear).
- old: `report.json`, the headline findings (hidden ones are not reported, so not counted).
Each claim gets a location `path::Qual.name`; for the old pipeline it is the innermost function
around the finding's first line in the scanned source.
"""

import hashlib
import json
from dataclasses import asdict, dataclass
from pathlib import Path

from bench.keys import definitions, enclosing


@dataclass(frozen=True)
class Claim:
    file: str
    function: str  # qualified name, "<module>" when outside any function
    line: int | None
    text: str  # the claim's own words: what the mechanism match reads
    quote: str
    source_quote: str
    severity: str
    verdict: str
    mode: str

    @property
    def location(self) -> str:
        return f"{self.file}::{self.function}"

    @property
    def key(self) -> str:
        """Same claim across runs: location and text."""
        return hashlib.sha256(f"{self.location}|{self.text}".encode()).hexdigest()[:16]

    def as_dict(self) -> dict[str, object]:
        return asdict(self) | {"location": self.location, "key": self.key}


def core_claims(out: Path) -> list[Claim]:
    doc = json.loads((out / "core-report.json").read_text(encoding="utf-8"))
    return [
        Claim(file=c["file"], function=c["function"], line=None, text=f"{c['exploit']} {c.get('verdict_reason', '')}".strip(),
              quote=c.get("quote", ""), source_quote=(c.get("source") or {}).get("quote", ""),
              severity=c.get("severity", ""), verdict=c.get("verdict", ""), mode="core")
        for c in doc.get("surviving_claims", [])
    ]


def old_claims(out: Path, source: Path) -> list[Claim]:
    doc = json.loads((out / "report.json").read_text(encoding="utf-8"))
    defs_by_file: dict[str, list] = {}  # type: ignore[type-arg]
    claims: list[Claim] = []
    for f in doc.get("findings", []):
        ev = f.get("evidence") or {}
        file, line = ev.get("file") or "", ev.get("start_line")
        function = "<module>"
        if file and line:
            if file not in defs_by_file:
                p = source / file
                defs_by_file[file] = definitions(file, p.read_bytes()) if p.is_file() and not p.is_symlink() else []
            d = enclosing(defs_by_file[file], int(line))
            if d is not None:
                function = d.qualname
        claims.append(Claim(file=file, function=function, line=line, text=f"{f.get('title', '')} {f.get('message', '')}".strip(),
                            quote="", source_quote="", severity=f.get("severity", ""), verdict="reported", mode="old"))
    return claims


def read_claims(mode: str, out: Path, source: Path) -> list[Claim]:
    if mode == "core":
        return core_claims(out)
    if mode == "old":
        return old_claims(out, source)
    raise ValueError(f"unknown mode {mode!r}")
