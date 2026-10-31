"""The corpus file, the archive pins, and where the harness keeps its working files.

`bench/corpus.yaml` lists every repo with its split, the commits, and a key: one or more items,
each with a one-sentence mechanism rubric and the required terms that make a match "clear".
The rubric is written from the advisory when the entry is added, before any run.

A key location is either `path::Qual.name` (exactly that function, class body or `<module>`) or a
file pattern without `::` (any claim in a matching file; `fnmatch` syntax, `**` allowed).
"""

import os
import re
from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

BENCH_DIR = Path(__file__).resolve().parent
CORPUS_FILE = BENCH_DIR / "corpus.yaml"
PINS_FILE = BENCH_DIR / "pins.yaml"
FETCH_LOG = BENCH_DIR / "fetch.log"
RESULTS_FILE = BENCH_DIR / "results.csv"

Split = Literal["dev", "heldout", "spent"]
# dev: scored development set; heldout: run only at release; spent: development repos already
# used for scoring (deepteam, langchain, Banks, PPTAgent, LightRAG), never reported as evidence.

_REPO = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
_SHA = re.compile(r"^[0-9a-f]{40}$")


class KeyItem(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str
    rubric: str  # one sentence, from the advisory (or the hand key), written before any run
    required_terms: list[str] = Field(min_length=1, max_length=4)
    locations: list[str] = []  # filled by `bench keys` for advisory entries; by hand for hand keys


class Entry(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str
    repo: str  # owner/name on github.com
    split: Split
    status: Literal["draft", "approved"] = "draft"  # only approved entries are fetched, run and scored
    language: Literal["python", "typescript", "javascript", "mixed"]
    bug_class: str
    advisory: str  # GHSA or CVE id, or "hand key"
    advisory_url: str | None = None
    pre_fix_commit: str  # the commit scanned (the fix commit's parent, or the hand key's commit)
    fix_commit: str | None = None  # None for hand keys
    items: list[KeyItem] = Field(min_length=1)
    notes: str = ""

    @field_validator("repo")
    @classmethod
    def _repo(cls, v: str) -> str:
        if not _REPO.match(v):
            raise ValueError(f"repo must be owner/name: {v!r}")
        return v

    @field_validator("pre_fix_commit", "fix_commit")
    @classmethod
    def _sha(cls, v: str | None) -> str | None:
        if v is not None and not _SHA.match(v):
            raise ValueError(f"commit must be a full 40-character sha: {v!r}")
        return v

    @model_validator(mode="after")
    def _hand_key(self) -> "Entry":
        if self.fix_commit is None and any(not i.locations for i in self.items):
            raise ValueError(f"{self.id}: a hand key (no fix commit) must list its locations")
        return self


class Corpus(BaseModel):
    model_config = ConfigDict(extra="forbid")

    entries: list[Entry] = []

    @model_validator(mode="after")
    def _unique(self) -> "Corpus":
        ids = [e.id for e in self.entries]
        dupes = {i for i in ids if ids.count(i) > 1}
        if dupes:
            raise ValueError(f"duplicate entry ids: {sorted(dupes)}")
        return self

    def get(self, entry_id: str) -> Entry:
        for e in self.entries:
            if e.id == entry_id:
                return e
        raise KeyError(entry_id)

    def chosen(self, split: Split, release: bool, ids: list[str] | None = None) -> list[Entry]:
        """Approved entries of one split. The held-out split needs `release`."""
        guard_split(split, release)
        out = [e for e in self.entries if e.split == split and e.status == "approved"]
        if ids:
            out = [e for e in out if e.id in ids]
        return out


class HeldOutError(Exception):
    pass


def guard_split(split: str, release: bool) -> None:
    if split == "heldout" and not release:
        raise HeldOutError("the held-out split is used only at release: pass --release")


def load_corpus(path: Path = CORPUS_FILE) -> Corpus:
    data = yaml.safe_load(path.read_text(encoding="utf-8")) if path.exists() else None
    return Corpus.model_validate(data or {})


def save_corpus(corpus: Corpus, path: Path = CORPUS_FILE) -> None:
    data = corpus.model_dump(mode="json", exclude_defaults=False)
    path.write_text(yaml.safe_dump(data, sort_keys=False, allow_unicode=True, width=100), encoding="utf-8")


def load_pins(path: Path = PINS_FILE) -> dict[str, str]:
    data = yaml.safe_load(path.read_text(encoding="utf-8")) if path.exists() else None
    return dict(data or {})


def save_pins(pins: dict[str, str], path: Path = PINS_FILE) -> None:
    path.write_text(yaml.safe_dump(dict(sorted(pins.items())), sort_keys=False), encoding="utf-8")


def work_dir() -> Path:
    """Archives, unpacked sources and run outputs: outside the repo, never inside a scanned tree."""
    override = os.environ.get("VIBESECURE_BENCH_DIR")
    if override:
        return Path(override)
    base = os.environ.get("LOCALAPPDATA") or os.environ.get("XDG_CACHE_HOME")
    return (Path(base) if base else Path.home() / ".cache") / "vibesecure-bench"


def source_dir(repo: str, commit: str, root: Path | None = None) -> Path:
    return (root or work_dir()) / "src" / f"{repo.replace('/', '__')}@{commit}"
