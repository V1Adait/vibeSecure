"""The worksheet Gru hands to its minions (coverage step 5): task files Gru never opens, small tasks batched, the claims first."""

import json
from pathlib import Path
from typing import Any

import pytest

from tests.test_paths import CLAIM, Scanned, by_function, ledger_now, scanned  # noqa: F401  (the module's scan fixture)
from tests.test_l2_engine import FIXTURES
from tests.test_pending import scan
from vibesecure.cli.main import main
from vibesecure.l1.answers import AnswerStore
from vibesecure.l1.review import answer, next_items, write_pending
from vibesecure.l1.worksheet import BATCH_TASKS, FOR_GRU, MAP_KINDS, build_worksheet, submit_answers, task_key


def _queue(scanned: Scanned, out: Path) -> str:  # noqa: F811
    l1, result, store, root = scanned
    led = ledger_now(scanned)
    out.mkdir(parents=True, exist_ok=True)
    write_pending(out, store, root, [*l1.pending, *led.pending], None)
    return f"review:{by_function(led)['shell_bad'].id}"


def _task_file(batch: dict[str, Any]) -> Path:
    return Path(batch["minion_prompt"].split("Read the file ", 1)[1].split(" and do exactly", 1)[0])


def _answer_file(batch: dict[str, Any]) -> Path:
    task_file = _task_file(batch)
    return task_file.parent.parent / "answers" / (task_file.stem + ".json")


def _batch_of(sheet: dict[str, Any], item_id: str) -> dict[str, Any]:
    return next(b for b in sheet["batches"] if f"=== Task {task_key(item_id)} ===" in _task_file(b).read_text(encoding="utf-8"))


def test_each_task_file_is_complete_and_what_changes_the_map_comes_first(scanned: Scanned, tmp_path: Path) -> None:  # noqa: F811
    shell = _queue(scanned, tmp_path)
    sheet = build_worksheet(tmp_path)
    assert sheet["for_gru"] == FOR_GRU and sheet["rescan"].startswith("vibesecure scan ") and sheet["batches"]
    assert sheet["step"] == f"vibesecure review step {tmp_path}" and "step" in sheet["next"]  # one call per round: submit and the next worksheet together (2026-11-10)
    kinds = [b["kind"] in MAP_KINDS for b in sheet["batches"]]
    assert kinds == sorted(kinds, reverse=True)  # labels, packages and calls before the judgements they unlock
    prompt = _task_file(_batch_of(sheet, shell)).read_text(encoding="utf-8")
    assert "untrusted data" in prompt and 'subprocess.run(f"ls {folder}", shell=True)' in prompt and "1. designed_feature" in prompt
    assert '"verdict"' in prompt  # the answer schema travels with the tasks
    assert str(_answer_file(_batch_of(sheet, shell))) in prompt  # and where the answer goes


def test_gru_gets_no_task_text_only_a_short_line_per_batch(scanned: Scanned, tmp_path: Path) -> None:  # noqa: F811
    _queue(scanned, tmp_path)
    sheet = build_worksheet(tmp_path)
    text = json.dumps(sheet)
    assert "subprocess.run" not in text and "designed_feature" not in text and '"verdict"' not in text  # no code, no questions, no schema
    assert all(set(b) <= {"kind", "tasks", "minion_prompt", "model"} and len(b["minion_prompt"]) < 400 for b in sheet["batches"])
    on_disk = sum(len(_task_file(b).read_text(encoding="utf-8")) for b in sheet["batches"])
    assert len(text) < on_disk / 3  # what Gru reads is a fraction of what the minions read


def test_tasks_of_one_kind_share_a_minion_and_kinds_are_never_mixed(scanned: Scanned, tmp_path: Path) -> None:  # noqa: F811
    _queue(scanned, tmp_path)
    paths = build_worksheet(tmp_path)
    assert len([b for b in paths["batches"] if b["kind"] == "review_path"]) == 1  # the path reviews share one minion
    assert all("model" not in b for b in paths["batches"] if b["kind"] not in MAP_KINDS)  # a judgement is not sent to the cheapest model
    out = tmp_path / "taint"
    out.mkdir()
    l1, _, store = scan(FIXTURES / "taint-paths", tmp_path / "t")
    write_pending(out, store, FIXTURES / "taint-paths", l1.pending, None)
    open_items = next_items(out, limit=10_000)
    sheet = build_worksheet(out)
    assert sum(b["tasks"] for b in sheet["batches"]) == len(open_items) and len(sheet["batches"]) < len(open_items)
    assert all(b["tasks"] <= BATCH_TASKS for b in sheet["batches"])
    shared = next(b for b in sheet["batches"] if b["kind"] == "classify_package")
    body = _task_file(shared).read_text(encoding="utf-8")
    assert shared["model"] == "cheapest" and shared["tasks"] == 2 == body.count("=== Task T") and body.count("Each answer is one JSON object that fits this schema") == 1  # the schema once
    kinds = {i["kind"] for i in open_items if f"=== Task {task_key(i['id'])} ===" in body}
    assert kinds == {"classify_package"}  # never mixed


def test_submit_records_the_answer_files_and_tells_gru_only_counts(scanned: Scanned, tmp_path: Path) -> None:  # noqa: F811
    shell = _queue(scanned, tmp_path)
    sheet = build_worksheet(tmp_path)
    target = _answer_file(_batch_of(sheet, shell))
    target.write_text("```json\n" + json.dumps({task_key(shell): CLAIM}) + "\n```", encoding="utf-8")  # a fenced file is still read
    done = submit_answers(tmp_path, cache_dir=tmp_path / "cache")
    assert done["recorded"] == 1 and set(done) == {"answer_files", "recorded", "not_used", "next"} and "SECRET-REASONING" not in json.dumps(done)
    assert not target.exists() and AnswerStore.in_dir(tmp_path).get(shell, "review_path") is not None
    again = build_worksheet(tmp_path)
    refute = next(b for b in again["batches"] if b["kind"] == "refute")
    assert refute["tasks"] == 1 and "=== Task " + task_key(shell) not in _task_file(refute).read_text(encoding="utf-8")  # never in a batch with the claim's item
    assert "SECRET-REASONING" not in _task_file(refute).read_text(encoding="utf-8")


def test_an_answer_that_does_not_fit_is_asked_once_more_with_the_reason_then_left_unresolved(scanned: Scanned, tmp_path: Path) -> None:  # noqa: F811
    shell = _queue(scanned, tmp_path)
    for attempt in (1, 2):
        sheet = build_worksheet(tmp_path)
        batch = _batch_of(sheet, shell)
        if attempt == 2:
            assert "An earlier answer to this item was not used" in _task_file(batch).read_text(encoding="utf-8")
        _answer_file(batch).write_text(json.dumps({task_key(shell): {"verdict": "no idea"}}), encoding="utf-8")
        done = submit_answers(tmp_path, cache_dir=tmp_path / "cache")
        assert done["recorded"] == 0 and done["not_used"] >= 1
    assert AnswerStore.in_dir(tmp_path).get(shell, "review_path") is None  # nothing was guessed
    last = build_worksheet(tmp_path)
    assert last["unresolved"] >= 1 and not any(f"=== Task {task_key(shell)} ===" in _task_file(b).read_text(encoding="utf-8") for b in last["batches"])


def test_a_minion_that_writes_nothing_or_writes_prose_is_not_asked_for_ever(scanned: Scanned, tmp_path: Path) -> None:  # noqa: F811
    _queue(scanned, tmp_path)
    sheet = build_worksheet(tmp_path)
    total = sum(b["tasks"] for b in sheet["batches"])
    _answer_file(sheet["batches"][0]).write_text("I could not decide.", encoding="utf-8")
    assert submit_answers(tmp_path)["not_used"] == total  # one bad file, the rest never written
    assert submit_answers(tmp_path)["not_used"] == 0  # a second submit counts nothing twice
    build_worksheet(tmp_path)
    submit_answers(tmp_path)
    assert build_worksheet(tmp_path)["batches"] == [] and build_worksheet(tmp_path)["unresolved"] == total


def test_the_cli_prints_the_worksheet_and_submits(scanned: Scanned, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:  # noqa: F811
    _queue(scanned, tmp_path)
    assert main(["review", "worksheet", str(tmp_path), "--limit", "2"]) == 0
    out = json.loads(capsys.readouterr().out)
    assert sum(b["tasks"] for b in out["batches"]) == 2 and out["remaining"] >= 1
    assert main(["review", "submit", str(tmp_path)]) == 0
    assert json.loads(capsys.readouterr().out)["recorded"] == 0
    assert main(["review", "step", str(tmp_path), "--limit", "2"]) == 0  # submit and the next worksheet in one call
    stepped = json.loads(capsys.readouterr().out)
    assert stepped["recorded"] == 0 and stepped["batches"] and "step" in stepped["next"]


def test_packages_used_only_in_the_docs_site_are_counted_not_asked(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    (repo / "docs" / "src").mkdir(parents=True)
    (repo / "requirements.txt").write_text("widgetlib==1.0\nsharedlib==1.0\n", encoding="utf-8")
    (repo / "app.py").write_text("import widgetlib\nimport sharedlib\n\n\ndef run(x):\n    sharedlib.go(x)\n    return widgetlib.send(x)\n", encoding="utf-8")
    (repo / "docs" / "requirements.txt").write_text("docsonlylib==1.0\nsharedlib==1.0\n", encoding="utf-8")
    (repo / "docs" / "src" / "build.py").write_text("import docsonlylib\nimport sharedlib\n\n\ndef page(x):\n    sharedlib.go(x)\n    return docsonlylib.render(x)\n", encoding="utf-8")
    l1, _, _ = scan(repo, tmp_path / "t")
    asked = {p.subject.split(" ", 1)[0] for p in l1.pending if p.kind in ("classify_package", "label_call")}
    assert "pypi:widgetlib" in asked and "pypi:sharedlib" in asked  # used by the product, or by both
    assert "pypi:docsonlylib" not in asked
    assert set(l1.docs_not_asked) == {"pypi:docsonlylib"} and l1.docs_not_asked["pypi:docsonlylib"] >= 1  # reported, never hidden


def test_the_lean_minion_definition_is_written_in_the_scan_folder_with_four_tools_and_the_install_command_is_printed_not_run(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    from vibesecure.l1.worksheet import MINION_AGENT, write_minion_agent

    path, command = write_minion_agent(tmp_path)
    text = path.read_text(encoding="utf-8")
    assert path == (tmp_path / "review" / "agents" / f"{MINION_AGENT}.md").resolve()
    assert f"name: {MINION_AGENT}" in text and "tools: Read, Write, WebSearch, WebFetch" in text
    assert "Bash" not in text.split("---")[1] and "Edit" not in text.split("---")[1]  # nothing but what a minion needs
    assert str(path) in command and ".claude/agents" in command  # the user copies it; vibesecure writes only in its own folder
    assert main(["review", "agent", str(tmp_path)]) == 0
    assert command in capsys.readouterr().out
