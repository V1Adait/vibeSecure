"""`bench score`: location recall and confirmed recall for one run.

For each key item:
- location hit: some reported claim sits at one of the item's locations;
- clear match: a location hit whose own words contain every required term (case-insensitive);
- borderline: a location hit missing a term. Listed for the person; their yes/no answers live in
  the run folder's `decisions.json` and count once given.
Confirmed recall counts clear matches and borderline claims the person said yes to. No model is used.
"""

import json
from dataclasses import dataclass, field
from fnmatch import fnmatch
from pathlib import Path

from bench.claims import Claim
from bench.corpus import Entry, KeyItem


def at_location(claim: Claim, location: str) -> bool:
    if "::" not in location:
        return fnmatch(claim.file, location)
    file, qual = location.split("::", 1)
    # exact: a `<module>` or class location (an import or a class attribute changed) must not
    # turn every function in the file or every method of the class into a hit
    return claim.file == file and claim.function == qual


def has_terms(claim: Claim, terms: list[str]) -> bool:
    text = claim.text.casefold()
    return all(t.casefold() in text for t in terms)


@dataclass
class ItemScore:
    entry: str
    item: str
    location_hit: bool = False
    confirmed: bool = False
    borderline: list[Claim] = field(default_factory=list)
    pending: int = 0  # borderline claims without the person's answer


def score_item(entry: Entry, item: KeyItem, claims: list[Claim], decisions: dict[str, bool]) -> ItemScore:
    s = ItemScore(entry.id, item.id)
    for c in claims:
        if not any(at_location(c, loc) for loc in item.locations):
            continue
        s.location_hit = True
        if has_terms(c, item.required_terms):
            s.confirmed = True
            continue
        s.borderline.append(c)
        answer = decisions.get(decision_key(entry.id, item.id, c))
        if answer is True:
            s.confirmed = True
        elif answer is None:
            s.pending += 1
    return s


def decision_key(entry_id: str, item_id: str, claim: Claim) -> str:
    return f"{entry_id}/{item_id}/{claim.key}"


def load_decisions(run_dir: Path) -> dict[str, bool]:
    p = run_dir / "decisions.json"
    return json.loads(p.read_text(encoding="utf-8")) if p.exists() else {}


def save_decision(run_dir: Path, key: str, yes: bool) -> None:
    d = load_decisions(run_dir)
    d[key] = yes
    (run_dir / "decisions.json").write_text(json.dumps(d, indent=1, sort_keys=True), encoding="utf-8")


@dataclass
class RunScore:
    items: list[ItemScore]
    missing: list[str]  # entries with no readable output (scan failed): counted as not found

    @property
    def location_recall(self) -> float:
        return sum(i.location_hit for i in self.items) / len(self.items) if self.items else 0.0

    @property
    def confirmed_recall(self) -> float:
        return sum(i.confirmed for i in self.items) / len(self.items) if self.items else 0.0

    @property
    def pending(self) -> int:
        return sum(i.pending for i in self.items if not i.confirmed)


def score_run(entries: list[Entry], claims_by_entry: dict[str, list[Claim] | None], decisions: dict[str, bool]) -> RunScore:
    items: list[ItemScore] = []
    missing: list[str] = []
    for e in entries:
        claims = claims_by_entry.get(e.id)
        if claims is None:
            missing.append(e.id)
            claims = []
        items.extend(score_item(e, it, claims, decisions) for it in e.items)
    return RunScore(items, missing)
