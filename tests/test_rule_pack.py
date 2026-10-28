"""Static checks on the Opengrep rule pack (no binary needed).

The rules' real behaviour is tested by Opengrep itself: `opengrep test src/vibesecure/rules/<language>`
(see docs/decisions.md). This guard makes sure no rule ships without both a case that must
fire (`ruleid:`) and a case that must not (`ok:`).
"""

import re
from pathlib import Path

import pytest

from vibesecure.l0.scan import default_rules_dir

RULES = default_rules_dir()
RULE_FILES = sorted(RULES.glob("*/*.yaml"))
_ID = re.compile(r"^\s*-\s+id:\s+(\S+)\s*$", re.MULTILINE)


def _test_file(rule_file: Path) -> Path:
    candidates = [p for p in rule_file.parent.glob(rule_file.stem + ".*") if p.suffix != ".yaml"]
    assert len(candidates) == 1, f"{rule_file.name} needs exactly one sibling test file"
    return candidates[0]


def test_the_rule_pack_is_not_empty() -> None:
    assert len(RULE_FILES) >= 4
    languages = {p.parent.name for p in RULE_FILES}
    assert {"python", "javascript", "sql"} <= languages


@pytest.mark.parametrize("rule_file", RULE_FILES, ids=lambda p: f"{p.parent.name}/{p.name}")
def test_every_rule_has_a_positive_and_a_negative_case(rule_file: Path) -> None:
    ids = _ID.findall(rule_file.read_text(encoding="utf-8"))
    assert ids, f"no rule ids found in {rule_file}"
    test_text = _test_file(rule_file).read_text(encoding="utf-8")
    for rule_id in ids:
        assert rule_id.startswith("vibesecure."), f"{rule_id}: rule ids must be namespaced"
        assert re.search(rf"ruleid:\s*{re.escape(rule_id)}\b", test_text), f"{rule_id}: no ruleid case"
        assert re.search(rf"\bok:\s*{re.escape(rule_id)}\b", test_text), f"{rule_id}: no ok case"


def test_rule_ids_are_unique_across_the_pack() -> None:
    seen: list[str] = []
    for rule_file in RULE_FILES:
        seen += _ID.findall(rule_file.read_text(encoding="utf-8"))
    assert len(seen) == len(set(seen))
    assert len(seen) == 9
