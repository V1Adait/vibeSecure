"""The hand-triage of the deepteam scan (tests/data/triage_deepteam.json) as a regression test.

Each entry is a real finding (its real stable id) with a label and the reason. A finding labelled out of scope must stay
out of the headline, and one labelled true must stay in it, so a fixed false positive cannot come back and a real finding
cannot quietly disappear. The file holds ids, labels and reasons only: no messages and no matched text.
"""

import json
from pathlib import Path

import pytest

from vibesecure.l0.scope import hidden_note, split_scope
from vibesecure.schema.finding import Finding

DATA = json.loads((Path(__file__).parent / "data" / "triage_deepteam.json").read_text(encoding="utf-8"))
PACKAGES = {key: (list(value[0]), bool(value[1])) for key, value in DATA["packages"].items()}
ENTRIES = [(e["label"], e["reason"], Finding.model_validate(e["finding"])) for e in DATA["entries"]]


def by_label(label: str) -> list[Finding]:
    return [f for lab, _, f in ENTRIES if lab == label]


def test_every_labelled_finding_is_a_real_finding_with_its_stable_id() -> None:
    assert len(ENTRIES) == len(DATA["entries"]) and len({f.id for _, _, f in ENTRIES}) == len(ENTRIES)
    assert all(reason for _, reason, _ in ENTRIES)  # a label without a reason is not a triage


def test_what_was_labelled_out_of_scope_stays_out_of_the_headline_and_everything_else_stays_in() -> None:
    kept, hidden = split_scope([f for _, _, f in ENTRIES], PACKAGES)
    assert {f.id for f in hidden} == {f.id for f in by_label("out_of_scope")}
    assert {f.id for f in kept} == {f.id for lab, _, f in ENTRIES if lab != "out_of_scope"}
    assert all(f.attrs["scope"] in ("docs", "dev") for f in hidden)  # tagged, not deleted: the finding is whole


def test_the_true_criticals_are_in_the_headline_and_the_docs_site_and_dev_ones_are_not() -> None:
    kept, hidden = split_scope([f for _, _, f in ENTRIES], PACKAGES)
    kept_criticals = {f.attrs.get("package") for f in kept if f.severity.value == "critical"}
    assert {"anyio", "pyjwt", "certifi", "claude-agent-sdk", "aiohttp"} <= kept_criticals  # aiohttp: disputed, still counted
    assert not ({"next", "black"} & kept_criticals)
    assert {f.attrs.get("package") for f in hidden if f.severity.value == "critical"} == {"next", "black"}


def test_hidden_findings_are_counted_by_severity_in_the_note() -> None:
    _, hidden = split_scope([f for _, _, f in ENTRIES], PACKAGES)
    note = hidden_note(hidden)
    assert note.startswith(f"{len(hidden)} hidden: docs and dev (") and "6 critical" in note
    assert hidden_note([]) == ""


@pytest.mark.parametrize("path,expected", [("docs/yarn.lock", "docs"), ("website/pages/a.mjs", "docs"), ("src/docs_helper.py", None), ("deepteam/docs/readme.py", "docs")])
def test_a_docs_folder_is_matched_by_folder_name_only(path: str, expected: str | None) -> None:
    from vibesecure.l0.scope import path_scope

    assert path_scope(path) == expected
