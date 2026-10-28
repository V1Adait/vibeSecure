"""Reviewed library knowledge: what specific library functions do, as data (decided 2026-10-28, D6).

The packs in `knowledge/*.yaml` hold facts about functions the model would otherwise have to
guess: which operation a call performs, what it does when it fails (raises, or returns a value
the caller must check), what a sanitiser neutralises, and which arguments make a call unsafe. A
pack entry labels a call without a model, so a scan with no key still labels the libraries the
packs cover. Entries are drafted by a model and reviewed by a person (`status`); they never gate
the discovery of unknown libraries, which stays with the model and the evidence.

An entry names the symbols as the call graph emits them (`_pickle.loads`, `asyncio.tasks.create_task`,
`node:child_process.exec` with or without the `node:`), and where they come from:
- python-stdlib, js-global (`eval`, `fetch`), node-builtin
- pypi or npm, with the package names the inventory may give the import: the import name is often
  all it has (`yaml` for PyYAML), so an entry lists every name it accepts
A symbol may use `*` (any text). The most specific match wins; two entries that claim the same
exact symbol for the same source are an error, so one call never has two answers.
"""

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Literal

import yaml
from pydantic import ValidationError, field_validator, model_validator

from vibesecure.schema.evidence import Frozen

Ecosystem = Literal["python-stdlib", "js-global", "node-builtin", "pypi", "npm"]
Failure = Literal["raises", "returns_false", "returns_nothing", "unknown"]
Neutralises = Literal["sql", "html", "shell", "path", "filename", "url", "prompt", "other"]
Status = Literal["drafted", "reviewed"]
PACK_VERSION = 1
CONFIDENCE = {"reviewed": 0.95, "drafted": 0.85}  # a drafted entry has not been checked by a person yet


class KnowledgeError(ValueError):
    """A pack that cannot be loaded. Never skipped: a missing pack would quietly turn into model guesses."""


class UnsafeArg(Frozen):
    """An argument that makes a call unsafe; matched against the call site's arguments later (phase 2)."""

    arg: str  # keyword name as written at the call site, or a position "0"
    when: Literal["true", "false", "always", "not", "mentions"]
    # true / false: the argument is that literal. always: the call is unsafe whatever it is given.
    # not: unsafe unless the argument is one of `values`. mentions: its text contains one of `values`.
    values: list[str] = []
    why: str


class KnowledgeEntry(Frozen):
    ecosystem: Ecosystem
    packages: list[str] = []  # pypi and npm only: every package name the import may arrive under
    symbols: list[str]
    operation: str
    failure: Failure = "unknown"  # what the call does when it fails, or when a check does not pass
    neutralises: list[Neutralises] = []  # sanitise and validate: what it makes safe
    unsafe_args: list[UnsafeArg] = []
    returns_external_data: bool = False
    data_arguments: list[str] = []
    why: str  # the one-sentence claim a reviewer checks
    status: Status = "drafted"

    @field_validator("symbols")
    @classmethod
    def _symbols(cls, v: list[str]) -> list[str]:
        if not v or any(not s.strip() for s in v):
            raise ValueError("an entry needs at least one symbol, and none may be empty")
        return v

    @model_validator(mode="after")
    def _source(self) -> "KnowledgeEntry":
        if self.ecosystem in ("pypi", "npm") and not self.packages:
            raise ValueError(f"a {self.ecosystem} entry must list the package names it accepts")
        if self.ecosystem not in ("pypi", "npm") and self.packages:
            raise ValueError("packages belong to pypi and npm entries only")
        if not self.why.strip():
            raise ValueError("an entry must say why in one sentence")
        return self


@dataclass
class Knowledge:
    entries: list[KnowledgeEntry] = field(default_factory=list)
    _exact: dict[tuple[str, str, str], KnowledgeEntry] = field(default_factory=dict, repr=False)
    _globs: list[tuple[int, str, str, re.Pattern[str], KnowledgeEntry]] = field(default_factory=list, repr=False)

    def add(self, entry: KnowledgeEntry, where: str) -> None:
        self.entries.append(entry)
        for name in entry.packages or [""]:
            norm = _norm_package(entry.ecosystem, name)
            for symbol in entry.symbols:
                if "*" in symbol:
                    pattern = re.compile("^" + ".*".join(re.escape(p) for p in symbol.split("*")) + "$")
                    self._globs.append((len(symbol.split("*")[0]), entry.ecosystem, norm, pattern, entry))
                    continue
                key = (entry.ecosystem, norm, symbol)
                if key in self._exact:
                    raise KnowledgeError(f"{where}: `{symbol}` is already claimed by another entry ({entry.ecosystem} {norm})")
                self._exact[key] = entry

    def match(self, package: str, symbol: str) -> KnowledgeEntry | None:
        """The entry for a call, given the label package (`stdlib:subprocess`, `pypi:yaml`, `npm:axios`) and symbol."""
        eco, name = _source_of(package)
        symbol = symbol.removeprefix("node:")
        hit = self._exact.get((eco, name, symbol))
        if hit is not None:
            return hit
        best: tuple[int, KnowledgeEntry] | None = None
        for specificity, g_eco, g_name, pattern, entry in self._globs:
            if g_eco == eco and g_name == name and pattern.match(symbol) and (best is None or specificity > best[0]):
                best = (specificity, entry)
        return best[1] if best else None


def _norm_package(ecosystem: str, name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower() if ecosystem == "pypi" else name


def _source_of(package: str) -> tuple[str, str]:
    """(ecosystem, package name) of a label package."""
    if package == "stdlib:js":
        return "js-global", ""
    if package == "stdlib:node":
        return "node-builtin", ""
    if package.startswith("stdlib:"):
        return "python-stdlib", ""
    eco, _, name = package.partition(":")
    return eco, _norm_package(eco, name)


def default_knowledge_dir() -> Path:
    return Path(__file__).resolve().parent.parent / "knowledge"


def load_knowledge(operations: frozenset[str], directory: Path | None = None) -> Knowledge:
    """Every pack in the folder. `operations` is the labelling vocabulary an entry's operation must belong to."""
    kb = Knowledge()
    for path in sorted((directory or default_knowledge_dir()).glob("*.yaml")):
        try:
            data = yaml.safe_load(path.read_text(encoding="utf-8"))
        except (OSError, yaml.YAMLError) as exc:
            raise KnowledgeError(f"{path.name}: cannot be read ({type(exc).__name__})") from exc
        if not isinstance(data, dict) or data.get("version") != PACK_VERSION or not isinstance(data.get("entries"), list):
            raise KnowledgeError(f"{path.name}: expected `version: {PACK_VERSION}` and a list of `entries`")
        for i, raw in enumerate(data["entries"], 1):
            where = f"{path.name} entry {i}"
            try:
                entry = KnowledgeEntry.model_validate(raw)
            except ValidationError as exc:
                raise KnowledgeError(f"{where}: {exc.errors()[0]['msg']} ({'.'.join(str(p) for p in exc.errors()[0]['loc'])})") from exc
            if entry.operation not in operations:
                raise KnowledgeError(f"{where}: `{entry.operation}` is not an operation the labelling knows")
            kb.add(entry, where)
    return kb


__all__ = ["CONFIDENCE", "Failure", "Knowledge", "KnowledgeEntry", "KnowledgeError", "Neutralises", "UnsafeArg", "default_knowledge_dir", "load_knowledge"]
