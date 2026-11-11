"""Work that is waiting for a judgement nobody has given yet: the review list.

The scan draws the map from the code alone. What needs reasoning is listed here and handed to the
user's coding agent, never guessed at. Every item has a stable id so an answer can be matched to it
later.

Kinds:
- `assumptions`: one area of the repo the map picked (the handlers of a file, the functions that do
  something dangerous, code many files depend on, a way in, a CI workflow, a model call): how it
  works, what it assumes to be safe, and whether each assumption can be broken (l2/assumptions.py).
- `refute`: a claim from an `assumptions` answer that passed the checks, for a different subagent to
  try to refute. It carries the claim and the code, not the first answer's reasoning.
- `describe`: optional names and one-line descriptions for the parts of the map (l1/floorplan.py).
  The scan is complete without them.
"""

from dataclasses import dataclass
from typing import Literal

Kind = Literal["assumptions", "refute", "describe"]
KINDS: tuple[Kind, ...] = ("assumptions", "refute", "describe")
OPTIONAL_KINDS: tuple[Kind, ...] = ("describe",)  # nice to have: never counted as unreviewed work


@dataclass(frozen=True)
class PendingItem:
    kind: Kind
    id: str  # stable: built from names, never from a line number
    subject: str
    why: str
    file: str = ""
    line: int = 0
    detail: str = ""  # the questions and what each block is
    # labelled blocks of code, (label, file, first line, last line, what it is)
    blocks: tuple[tuple[str, str, int, int, str], ...] = ()
    claim_from: str = ""  # refute items: the item whose answer made the claim; a different subagent must answer this one
    severity: str = ""
    rejected: str = ""  # why the agent's last answer to this item was rejected: the item is asked again


def count_by_kind(items: list[PendingItem]) -> dict[str, int]:
    return {k: n for k in KINDS if (n := sum(1 for i in items if i.kind == k))}


def required(items: list[PendingItem]) -> list[PendingItem]:
    """The items whose answer the verdict waits for."""
    return [i for i in items if i.kind not in OPTIONAL_KINDS]


__all__ = ["KINDS", "OPTIONAL_KINDS", "PendingItem", "count_by_kind", "required"]
