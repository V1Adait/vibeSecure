"""Ask only what a path needs (coverage step 3, option A), one worksheet per package for one subagent."""

import json
from pathlib import Path

import pytest

from tests.test_l2_engine import FIXTURES
from tests.test_pending import scan
from vibesecure.graph.sqlite_store import SqliteGraphStore
from vibesecure.l1.answers import AnswerRejected, AnswerStore
from vibesecure.l1.pipeline import L1Result
from vibesecure.l1.review import answer, next_items, verdict, write_pending
from vibesecure.l2 import L2Result

Scanned = tuple[L1Result, L2Result, SqliteGraphStore]


@pytest.fixture(scope="module")
def scanned(tmp_path_factory: pytest.TempPathFactory) -> Scanned:
    return scan(FIXTURES / "label-needs", tmp_path_factory.mktemp("n"))


def test_only_calls_a_path_could_need_are_asked_and_the_rest_are_counted(scanned: Scanned) -> None:
    l1 = scanned[0]
    asked = {p.subject.split(" ", 1)[1].rsplit(".", 1)[-1] for p in l1.pending if p.kind == "label_call"}
    assert {"send", "fetch", "Document", "save"} <= asked  # data in, result used, data on the object it is called on
    assert "configure" not in asked  # constants in, result thrown away
    assert l1.labels_not_asked == {"pypi:widgetlib": 1}


def test_the_queue_has_one_worksheet_per_package_and_its_answer_is_stored_per_function(scanned: Scanned, tmp_path: Path) -> None:
    l1, _, store = scanned
    write_pending(tmp_path, store, FIXTURES / "label-needs", l1.pending, None)
    items = json.loads((tmp_path / "pending.json").read_text(encoding="utf-8"))["items"]
    sheets = [i for i in items if i["kind"] == "label_package"]
    assert len(sheets) == 1 and not any(i["kind"] == "label_call" for i in items)
    sheet = sheets[0]
    assert sheet["id"] == "labels:pypi:widgetlib" and "S1 |" in sheet["code"] and len(sheet["symbols"]) == len(sheet["label_ids"]) >= 4
    send = next(s for s in sheet["symbols"] if s.endswith("send"))
    with pytest.raises(AnswerRejected):  # a function the worksheet does not list: nothing is stored
        answer(tmp_path, sheet["id"], {"labels": [{"symbol": send, "operation": "http_request"}, {"symbol": "widgetlib.other", "operation": "none"}]}, cache_dir=tmp_path / "c")
    assert "1 label(s)" in answer(tmp_path, sheet["id"], {"labels": [{"symbol": send, "operation": "http_request", "data_arguments": ["0"]}]}, cache_dir=tmp_path / "c")
    stored = AnswerStore.in_dir(tmp_path).label("pypi:widgetlib", send)
    assert stored is not None and stored.operation == "http_request"  # read back exactly as a label_call answer
    left = next_items(tmp_path, kind="label_package")
    assert left and send not in left[0]["symbols_left"] and len(left[0]["symbols_left"]) == len(sheet["symbols"]) - 1
    assert verdict(tmp_path)["waiting_by_kind"].get("label_package") == 1
