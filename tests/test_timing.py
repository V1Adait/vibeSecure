"""Phase timing: the clock, the progress callback, and the timings a scan reports."""

import time
from pathlib import Path

from vibesecure.graph.sqlite_store import SqliteGraphStore
from vibesecure.l0.coverage import list_files
from vibesecure.l1.pipeline import ModelSetup, run_l1
from vibesecure.l1.timing import PhaseClock

FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "express-api"


def test_the_clock_charges_time_to_the_phase_that_just_ended() -> None:
    told: list[tuple[str, float]] = []
    clock = PhaseClock(on_done=lambda phase, secs: told.append((phase, secs)))
    time.sleep(0.02)
    clock.mark("first")
    clock.mark("second")
    clock.mark("first")
    assert [p for p, _ in told] == ["first", "second", "first"] and clock.seconds["first"] >= 0.02 > clock.seconds["second"]


def test_the_summary_lists_the_slowest_phases_first_and_drops_the_trivial() -> None:
    text = PhaseClock({"slow": 30.0, "fast": 0.1, "medium": 10.0}).summary()
    assert text == "slow 30s (75%), medium 10s (25%)"
    assert PhaseClock({"a": 0.1}).summary() == "under a second"


def test_a_scan_reports_the_time_of_each_phase_and_tells_progress_as_it_goes(tmp_path: Path) -> None:
    told: list[str] = []
    l1 = run_l1(FIXTURE, list_files(FIXTURE), SqliteGraphStore(), None, models=ModelSetup(None, None, "m", "n", "none"), fetch=None,
                work_dir=tmp_path, progress=lambda phase, secs: told.append(phase))  # fmt: skip
    assert list(l1.timings) == told and told[0] == "inventory" and told[-1] == "store graph" and "call graph" in told
    assert l1.code_graph is not None and {"parse and structure", "resolve by names and imports"} <= set(l1.code_graph.stats.timings)
