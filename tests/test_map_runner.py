"""`vibesecure map run` / the map drawn by scan: vibesecure starts the person's Claude Code per task (a recorded stand-in here)."""

from __future__ import annotations

import json
import sys
from pathlib import Path

from tests.test_fppipeline import GOOD, make_repo
from vibesecure.cli import map_runner
from vibesecure.l1.fpscan.pipeline import start

# plays Claude Code: reads its one-line prompt, does the task in the folder it was started in (the scan folder), prints a result
AGENT = """
import json, os, re, sys
prompt = sys.stdin.read()
task = re.search(r"task file (.+?) and do", prompt).group(1)
log = open("agent-log.txt", "a", encoding="utf-8"); log.write(os.getcwd() + "|" + task + "\\n")
if "author" in task:
    open("architecture.json", "w", encoding="utf-8").write(GOOD)
else:
    for name in os.listdir("descriptions"):
        path = os.path.join("descriptions", name)
        data = json.load(open(path, encoding="utf-8"))
        for section in data.values():
            for k, v in section.items():
                v["description"] = "Does the job of " + k + "."
        json.dump(data, open(path, "w", encoding="utf-8"))
print(json.dumps({"type": "result", "result": "done"}))
"""


def test_the_runner_draws_the_whole_map_with_one_call(tmp_path: Path) -> None:
    out = tmp_path / "out"
    task = start(make_repo(tmp_path), str(out), headless=True)
    (out / "map-task.json").write_text(json.dumps(task), encoding="utf-8")
    agent = tmp_path / "agent.py"
    agent.write_text(f"GOOD = {json.dumps(json.dumps(GOOD))}\n" + AGENT, encoding="utf-8")
    said: list[str] = []
    done = map_runner.draw(out, say=said.append, exe=sys.executable, args=(str(agent),))
    assert done["next"] == "done" and done["unresolved"]["files"] == 0 and (out / "graph.html").is_file()
    runs = (out / "agent-log.txt").read_text(encoding="utf-8").splitlines()
    assert all(Path(r.split("|")[0]) == out.resolve() for r in runs)  # every task ran in the scan folder
    assert "author" in runs[0] and len(runs) >= 2
    assert any("claude-sonnet-5-5" in s for s in said) and any("claude-haiku-5-5" in s for s in said)
    assert json.loads((out / "map-task.json").read_text(encoding="utf-8"))["next"] == "done"


def test_each_task_may_write_only_in_the_scan_folder_and_runs_no_shell() -> None:
    author, describe = map_runner.args_for("author", "C:/repo"), map_runner.args_for("describe", "C:/repo")
    allowed = author[author.index("--allowedTools") + 1]
    assert allowed == "Read,Grep,Glob,Write(./**),Edit(./**)" and "Bash" not in " ".join(author)
    assert author[author.index("--tools") + 1] == "Read,Grep,Glob,Write,Edit" and "dontAsk" in author
    assert author[author.index("--model") + 1] == "claude-sonnet-5-5" and describe[describe.index("--model") + 1] == "claude-haiku-5-5"
    assert author[author.index("--add-dir") + 1] == "C:/repo"  # the repository is read as data, not opened as the project


def test_a_headless_task_does_not_ask_for_a_command(tmp_path: Path) -> None:
    out = tmp_path / "out"
    start(make_repo(tmp_path), str(out), headless=True)
    text = (out / "author" / "task.md").read_text(encoding="utf-8")
    assert "You cannot run commands" in text and "-m vibesecure.l1.fpscan.author check" not in text
    start(make_repo(tmp_path / "b"), str(tmp_path / "out2"))
    assert "-m vibesecure.l1.fpscan.author check" in (tmp_path / "out2" / "author" / "task.md").read_text(encoding="utf-8")
