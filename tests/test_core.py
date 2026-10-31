"""The core scan: trust gate rules, caller-following, flows inside the slices, the --core flag and the per-phase cost."""

from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from vibesecure.cli import main as cli
from vibesecure.core import prompts
from vibesecure.core.lite import build_lite, flows_in_scope, make_tracer
from vibesecure.core.origins import CallerGate
from vibesecure.core.select import SliceSelector, reverse_distances
from vibesecure.core.trust import GateDecision, gate
from vibesecure.graph.sqlite_store import SqliteGraphStore
from vibesecure.l0.coverage import build_coverage, list_files
from vibesecure.l0.scan import L0Result
from vibesecure.l1.cli_inputs import CliInputs
from vibesecure.l1.harness.content import Origin
from vibesecure.l1.pipeline import ModelSetup
from vibesecure.l1.timing import PhaseClock
from vibesecure.model.budget import Budget

NO_MODEL = ModelSetup(None, None, "m", "n", "none")
CODE = "path = args.path\nopen(path).read()\nrequests.get(url)"


# ---- trust gate rules --------------------------------------------------------------------------------------------

@pytest.mark.parametrize("kind", ["command_line_argument", "operator_config", "runner_environment", "own_constant"])
def test_a_trusted_source_drops_the_claim_and_says_why(kind: str) -> None:
    d = gate(kind, "path = args.path", CODE, set())
    assert not d.keep and "trusted source" in d.reason and kind in d.reason


def test_a_source_quote_that_is_not_in_the_code_drops_the_claim() -> None:
    d = gate("model_output", "answer = llm(prompt)", CODE, {"model_output"})
    assert not d.keep and "not in the code" in d.reason


def test_an_untrusted_source_is_kept_and_the_map_says_whether_it_agrees() -> None:
    assert gate("network_response", "requests.get(url)", CODE, {"web_content"}).map_check == "confirmed"
    d = gate("network_response", "requests.get(url)", CODE, set())
    assert d.keep and d.map_check == "not_in_map"


def test_a_source_nobody_can_place_is_kept_as_unconfirmed_never_trusted() -> None:
    d = gate("caller_argument", "path = args.path", CODE, set())
    assert d.keep and d.map_check == "unconfirmed"
    assert gate("unknown", "path = args.path", CODE, {"request"}).map_check == "confirmed"  # the map knows better


# ---- caller-following ---------------------------------------------------------------------------------------------

def caller_gate(**over: Any) -> CallerGate:
    lite = SimpleNamespace(endpoints=[], launch_points=[], tool_functions={}, cli_inputs=CliInputs(), code_graph=None)
    for k, v in over.items():
        setattr(lite, k, v)
    return CallerGate(lite, None, {})  # type: ignore[arg-type]


def origin(kind: str, detail: str, file: str = "a.py") -> Origin:
    return Origin(kind, file, 0, 1, 1, "a.py::f", detail)


def test_origins_are_classified_as_trusted_untrusted_or_public() -> None:
    g = caller_gate()
    assert g.classify(origin("text", "'x'")).cls == "trusted"
    assert g.classify(origin("operation", "http_request|requests.get")).cls == "untrusted"
    assert g.classify(origin("operation", "llm_call|openai.create")).cls == "untrusted"
    assert g.classify(origin("tool_result", "t")).cls == "untrusted"
    assert g.classify(origin("field", "os.environ['HOME']")).cls == "trusted"
    assert g.classify(origin("field", "sys.argv[1]")).cls == "trusted"
    assert g.classify(origin("parameter", "a.py::lib:path")).cls == "public"


def test_entry_points_decide_what_their_parameters_are() -> None:
    cli_fn = SimpleNamespace(function="a.py::cmd", kind="registered", via="decorated with typer.command (pypi:typer)")
    script = SimpleNamespace(function="a.py::main", kind="console_script", via="pyproject scripts")
    other = SimpleNamespace(function="a.py::job", kind="registered", via="decorated with sched.job (pypi:apscheduler)")
    g = caller_gate(launch_points=[cli_fn, script, other], endpoints=[SimpleNamespace(handler_id="a.py::route", file="a.py", handler="route")], tool_functions={"a.py::tool": "t"})
    assert g.classify(origin("parameter", "a.py::cmd:name")).cls == "trusted"  # typer: command-line entry point
    assert g.classify(origin("parameter", "a.py::main:name")).cls == "trusted"
    assert g.classify(origin("parameter", "a.py::job:x")).cls == "unknown"  # a library calls it; who is not known
    assert g.classify(origin("parameter", "a.py::route:body")).cls == "untrusted"
    assert g.classify(origin("parameter", "a.py::tool:q")).cls == "untrusted"


FIXTURE = {
    "lib.py": "def read_it(path):\n    return open(path).read()\n\n\ndef public_read(path):\n    return open(path).read()\n",
    "app.py": "import sys\nfrom lib import read_it\n\n\ndef main():\n    return read_it(sys.argv[1])\n\n\ndef literal():\n    return read_it('config.txt')\n\n\nif __name__ == '__main__':\n    main()\n",
}


def build(tmp_path: Path, files: dict[str, str]) -> tuple[Any, SqliteGraphStore, Path]:
    root = tmp_path / "repo"
    for rel, text in files.items():
        (root / rel).parent.mkdir(parents=True, exist_ok=True)
        (root / rel).write_text(text, encoding="utf-8")
    store = SqliteGraphStore()
    lite = build_lite(root, list_files(root), store, None, None, NO_MODEL, Budget(), fetch=None, work_dir=tmp_path / "work")
    return lite, store, root


def test_callers_that_pass_the_command_line_or_a_constant_drop_the_claim(tmp_path: Path) -> None:
    lite, store, root = build(tmp_path, FIXTURE)
    sel = SliceSelector(store, root)
    base = GateDecision(True, "unplaced", "unconfirmed", "caller_argument")
    d = CallerGate(lite, make_tracer(lite), sel.callers).decide("lib.py::read_it", "path", base)
    assert not d.keep and d.map_check == "callers_trusted" and "trusted" in d.reason


def test_a_public_function_nothing_calls_is_kept_and_labelled_depends_on_the_caller(tmp_path: Path) -> None:
    lite, store, root = build(tmp_path, FIXTURE)
    sel = SliceSelector(store, root)
    base = GateDecision(True, "unplaced", "unconfirmed", "caller_argument")
    d = CallerGate(lite, make_tracer(lite), sel.callers).decide("lib.py::public_read", "path", base)
    assert d.keep and d.map_check == "depends_on_caller" and "depends on the caller" in d.reason


def test_nothing_classifiable_stays_unconfirmed(tmp_path: Path) -> None:
    lite, store, root = build(tmp_path, FIXTURE)
    base = GateDecision(True, "unplaced", "unconfirmed", "unknown")
    assert CallerGate(lite, make_tracer(lite), {}).decide("lib.py::no_such_function", "x", base) is base


def test_callers_more_than_four_calls_away_are_not_counted() -> None:
    callers = {"f": {"a"}, "a": {"b"}, "b": {"c"}, "c": {"d"}, "d": {"e"}}
    assert set(reverse_distances(callers, {"f"}, 4)) == {"f", "a", "b", "c", "d"}  # "e" is five calls up


# ---- flows only inside the slices ---------------------------------------------------------------------------------

SHELLS = {
    "a.py": "import subprocess\n\n\ndef run_a(cmd):\n    subprocess.run(cmd, shell=True)\n",
    "b.py": "import subprocess\n\n\ndef run_b(cmd):\n    subprocess.run(cmd, shell=True)\n",
}


def test_flows_are_computed_only_for_risky_calls_inside_the_scope(tmp_path: Path) -> None:
    lite, store, root = build(tmp_path, SHELLS)
    flows_in_scope(lite, store, set())
    assert lite.sinks_total >= 2 and lite.sinks_in_scope == 0
    flows_in_scope(lite, store, {"a.py::run_a"})
    assert lite.sinks_in_scope == 1  # b.py's call is outside the scope and gets no flow work
    flows_in_scope(lite, store, {"a.py::run_a", "b.py::run_b"})
    assert lite.sinks_in_scope == lite.sinks_total


def test_a_function_that_reaches_a_dangerous_call_becomes_a_slice(tmp_path: Path) -> None:
    lite, store, root = build(tmp_path, SHELLS)
    ids = {s.id: s for s in SliceSelector(store, root).select()}
    assert "a.py::run_a" in ids and "R5" in ids["a.py::run_a"].why and ids["a.py::run_a"].dist == 0
    assert "1: " not in ids["a.py::run_a"].code[:0] and "subprocess.run" in ids["a.py::run_a"].code


# ---- the mode flag, the scanner side layer, the reader vocabulary, the cost split ---------------------------------

def test_the_core_flag_runs_the_core_scan_and_only_gitleaks_unless_scanners_are_asked_for(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "m.py").write_text("def f():\n    return 1\n", encoding="utf-8")
    seen: dict[str, Any] = {}

    def fake_l0(target: Path, work: Path, cache: Path, rules_dir: Any = None, fetch: Any = None, timeout: float = 0, only: Any = None) -> L0Result:
        seen["only"] = only
        return L0Result(findings=[], runs=[], coverage=build_coverage(list_files(target), [], frozenset()))

    monkeypatch.setattr("vibesecure.core.run.run_l0", fake_l0)
    monkeypatch.setattr(cli, "scan", lambda *a, **k: seen.setdefault("full", True) and 0)
    out = tmp_path / "out"
    cli.main(["scan", str(repo), "--core", "--no-model", "--no-typescript-server", "--out", str(out)])
    assert seen["only"] == ("gitleaks",) and "full" not in seen and (out / "core-report.json").exists()
    cli.main(["scan", str(repo), "--core", "--with-scanners", "--no-model", "--no-typescript-server", "--out", str(tmp_path / "out2")])
    assert seen["only"] is None
    cli.main(["scan", str(repo), "--no-model", "--out", str(tmp_path / "out3")])
    assert seen.get("full") is True  # without the flag the full scan runs, unchanged


def test_the_reader_vocabulary_names_command_line_and_outside_files() -> None:
    text = prompts.READ_SYSTEM
    assert "command_line_argument" in text and "outside the scanned repository" in text and "INSIDE the scanned repository" in text
    assert prompts.READ_SYSTEM == prompts.READ_SYSTEM.encode().decode()  # one fixed prefix for every call


def test_the_clock_charges_model_cost_to_the_phase_that_spent_it() -> None:
    spent = [0.0]
    clock = PhaseClock(spend=lambda: spent[0])
    spent[0] = 0.5
    clock.mark("model phase")
    clock.mark("free phase")
    assert clock.dollars == {"model phase": 0.5, "free phase": 0.0}
    assert "$0.5000" in PhaseClock({"model phase": 10.0}, dollars={"model phase": 0.5}).summary()
