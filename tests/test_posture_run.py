"""One Posture run, offline: it refuses to start without a current Ship run, saves the scorecard, shows the previous
run's score, and the CLI prints the unprotected controls."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

from vibesecure.improve import posture, prompts, ship

from tests.test_ship_run import AGENT, _no_network, _site, scanned  # noqa: F401  (the fixture)


def _ship(scanned: Path, tmp_path: Path) -> None:
    script = tmp_path / "agent.py"
    script.write_text(f"SHIP = {prompts.SHIP!r}\n" + AGENT, encoding="utf-8")
    ship.run(scanned, say=lambda s: None, cache_dir=tmp_path / "cache", fetch=_no_network, exe=sys.executable,
             agent_args=(str(script),), get=_site, use_agent=True)  # fmt: skip


def test_posture_needs_a_current_ship_run(scanned: Path, tmp_path: Path) -> None:  # noqa: F811
    with pytest.raises(posture.PostureError, match="run Ship first"):
        posture.run(scanned, tmp_path / "cache", say=lambda s: None)
    _ship(scanned, tmp_path)
    (tmp_path / "app" / "server.py").write_text("def admin():\n    return []\n", encoding="utf-8")
    with pytest.raises(posture.PostureError, match="older code"):
        posture.run(scanned, tmp_path / "cache", say=lambda s: None)
    assert posture.runs(scanned) == []  # nothing saved when it cannot start


def test_a_run_is_saved_and_shows_the_previous_score(scanned: Path, tmp_path: Path) -> None:  # noqa: F811
    _ship(scanned, tmp_path)
    first = posture.run(scanned, tmp_path / "cache", say=lambda s: None)
    controls = {c["control"]: c for c in first["scorecard"]["controls"]}
    assert len(controls) == 40 and controls["C01"]["state"] == "unprotected"
    assert controls["C01"]["title"] == "Admin and internal routes need a login" and controls["C01"]["group"] == "access"
    assert first["previous_score"] is None and first["current"]
    second = posture.run(scanned, tmp_path / "cache", say=lambda s: None)
    assert second["previous"] == first["id"] and second["previous_score"] == first["scorecard"]["score"]["percent"]
    assert posture.runs(scanned) == [second["id"], first["id"]]
    assert posture.view(scanned, "../../etc") is None


def test_the_cli_runs_posture(scanned: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:  # noqa: F811
    from vibesecure.cli import main as cli

    assert cli.main(["posture", str(scanned)]) == 2
    assert "run Ship first" in capsys.readouterr().err
    _ship(scanned, tmp_path)
    assert cli.main(["posture", str(scanned)]) == 0
    out = capsys.readouterr().out
    assert "unprotected: C01 Admin and internal routes need a login" in out and "Posture: " in out
