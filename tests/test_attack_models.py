from __future__ import annotations

import json
from pathlib import Path

import pytest

from vibesecure.attack import models
from vibesecure.attack.launch import orchestrator_args, write_launch_files
from vibesecure.attack.minions import minions


def test_the_defaults_are_the_settled_models() -> None:
    assert models.DEFAULTS == {
        "orchestrator": "claude-opus-4-6", "prober": "claude-sonnet-5-5", "fast-prober": "claude-haiku-5-5",
        "checker": "claude-sonnet-5-5", "routes": "claude-sonnet-5-5", "chat": "claude-sonnet-5-5",
    }
    assert "claude-sonnet-4-6" not in models.DEFAULTS.values()


def test_nothing_saved_means_the_defaults(tmp_path: Path) -> None:
    assert models.load(tmp_path) == models.DEFAULTS


def test_a_saved_choice_wins_and_only_changes_are_kept(tmp_path: Path) -> None:
    got = models.save({"prober": "claude-opus-5-5", "checker": "claude-sonnet-5-5", "chat": ""}, tmp_path)
    assert got["prober"] == "claude-opus-5-5" and got["checker"] == "claude-sonnet-5-5" and got["chat"] == models.DEFAULTS["chat"]
    # a default we change later still reaches anyone who never changed that role
    assert json.loads((tmp_path / models.FILE).read_text(encoding="utf-8")) == {"prober": "claude-opus-5-5"}
    assert models.save({}, tmp_path) == models.DEFAULTS  # saving nothing resets everything


@pytest.mark.parametrize("bad", ["--dangerously-skip-permissions", "-x", "a b", "opus;rm -rf", "", "x" * 80, 5, ["a"]])
def test_a_name_that_is_not_a_plain_id_is_refused_and_nothing_is_saved(tmp_path: Path, bad: object) -> None:
    models.save({"prober": "claude-opus-5-5"}, tmp_path)
    if bad == "":
        assert models.save({"prober": bad}, tmp_path)["prober"] == models.DEFAULTS["prober"]  # empty is "use the default"
        return
    with pytest.raises(models.ModelError):
        models.save({"prober": bad}, tmp_path)
    assert models.load(tmp_path)["prober"] == "claude-opus-5-5"


def test_an_unknown_role_is_refused(tmp_path: Path) -> None:
    with pytest.raises(models.ModelError):
        models.save({"nobody": "claude-opus-5-5"}, tmp_path)
    with pytest.raises(models.ModelError):
        models.save(["prober"], tmp_path)


def test_a_damaged_or_hand_edited_file_never_reaches_a_command_line(tmp_path: Path) -> None:
    (tmp_path / models.FILE).write_text(json.dumps({"prober": "--bad flag", "nobody": "x", "checker": "claude-opus-5-5"}), encoding="utf-8")
    got = models.load(tmp_path)
    assert got["prober"] == models.DEFAULTS["prober"] and got["checker"] == "claude-opus-5-5" and set(got) == set(models.DEFAULTS)
    (tmp_path / models.FILE).write_text("not json", encoding="utf-8")
    assert models.load(tmp_path) == models.DEFAULTS


def test_the_subagents_and_the_orchestrator_use_the_chosen_models(tmp_path: Path) -> None:
    chosen = {**models.DEFAULTS, "prober": "claude-opus-5-5", "fast-prober": "claude-sonnet-5-5", "checker": "claude-haiku-5-5", "orchestrator": "claude-opus-5-5"}
    m = minions(chosen)
    assert (m["prober"]["model"], m["fast-prober"]["model"], m["checker"]["model"]) == ("claude-opus-5-5", "claude-sonnet-5-5", "claude-haiku-5-5")
    assert minions()["prober"]["model"] == "claude-sonnet-5-5"  # no choice: the defaults
    mcp, agents = write_launch_files(tmp_path, ["serve"], chosen)
    assert json.loads(agents.read_text(encoding="utf-8"))["prober"]["model"] == "claude-opus-5-5"
    assert json.loads((tmp_path / "models.json").read_text(encoding="utf-8")) == chosen  # the run keeps what it ran on
    args = orchestrator_args(mcp, agents, model=chosen["orchestrator"])
    assert args[args.index("--model") + 1] == "claude-opus-5-5"


def test_the_route_classifier_uses_the_chosen_model() -> None:
    from vibesecure.attack import routes

    args = routes.agent_args(Path("."), [], "claude-opus-5-5")
    assert args[args.index("--model") + 1] == "claude-opus-5-5"
    args = routes.agent_args(Path("."), [])
    assert args[args.index("--model") + 1] == "claude-sonnet-5-5"


def test_a_run_folder_finds_its_cache(tmp_path: Path) -> None:
    assert models.cache_of(tmp_path / "attacks" / "run1") == tmp_path
    assert models.cache_of(tmp_path / "elsewhere") is None
