"""The worksheet Gru hands to its minions (coverage step 5): one complete prompt per task, the claims first."""

import json
from pathlib import Path

import pytest

from tests.test_paths import CLAIM, Scanned, by_function, ledger_now, scanned  # noqa: F401  (the module's scan fixture)
from vibesecure.cli.main import main
from vibesecure.l1.review import answer, write_pending
from vibesecure.l1.worksheet import FOR_GRU, build_worksheet


def _queue(scanned: Scanned, out: Path) -> str:  # noqa: F811
    l1, result, store, root = scanned
    led = ledger_now(scanned)
    out.mkdir(parents=True, exist_ok=True)
    write_pending(out, store, root, [*l1.pending, *led.pending], None)
    return f"review:{by_function(led)['shell_bad'].id}"


def test_each_task_is_one_complete_prompt_and_the_most_severe_claims_come_first(scanned: Scanned, tmp_path: Path) -> None:  # noqa: F811
    shell = _queue(scanned, tmp_path)
    sheet = build_worksheet(tmp_path)
    assert sheet["for_gru"] == FOR_GRU and sheet["rescan"].startswith("vibesecure scan ") and sheet["tasks"]
    first = sheet["tasks"][0]
    assert first["severity"] == "critical" and first["kind"] == "review_path"
    shell_task = next(t for t in sheet["tasks"] if t["id"] == shell)
    prompt = shell_task["minion_prompt"]
    assert "untrusted data" in prompt and 'subprocess.run(f"ls {folder}", shell=True)' in prompt and "1. designed_feature" in prompt
    assert '"verdict"' in prompt  # the answer schema travels with the prompt
    assert shell_task["submit"] == f"vibesecure review answer --out {tmp_path} {shell} @answer.json"


def test_a_refutation_task_names_the_item_its_minion_must_not_have_seen_and_carries_none_of_its_reasoning(scanned: Scanned, tmp_path: Path) -> None:  # noqa: F811
    shell = _queue(scanned, tmp_path)
    answer(tmp_path, shell, CLAIM, cache_dir=tmp_path / "cache")
    tasks = build_worksheet(tmp_path)["tasks"]
    assert shell not in {t["id"] for t in tasks}  # answered
    refute = next(t for t in tasks if t["kind"] == "refute")
    assert refute["different_minion_from"] == shell and "SECRET-REASONING" not in refute["minion_prompt"]


def test_the_cli_prints_the_worksheet(scanned: Scanned, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:  # noqa: F811
    _queue(scanned, tmp_path)
    assert main(["review", "worksheet", str(tmp_path), "--limit", "2"]) == 0
    out = json.loads(capsys.readouterr().out)
    assert len(out["tasks"]) == 2 and out["remaining"] >= 1
