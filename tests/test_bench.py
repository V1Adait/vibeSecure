"""The corpus and scoring harness (bench/). No network: fetch uses a fake opener."""

import csv
import hashlib
import io
import json
import subprocess
import tarfile
from pathlib import Path

import pytest
from pydantic import ValidationError

from bench import fetch as fetch_mod
from bench import run as run_mod
from bench.claims import Claim, core_claims, old_claims
from bench.corpus import Corpus, Entry, HeldOutError, guard_split, load_pins, source_dir
from bench.keys import changed_functions
from bench.sample import COLUMNS, draw, precision, write_sample
from bench.score import at_location, decision_key, score_run
from bench.stability import compare

SHA1 = "a" * 40
SHA2 = "b" * 40


def _entry(**kw: object) -> Entry:
    base: dict[str, object] = {
        "id": "e1", "repo": "o/r", "split": "dev", "status": "approved", "language": "python", "bug_class": "x",
        "advisory": "GHSA-x", "pre_fix_commit": SHA1, "fix_commit": SHA2,
        "items": [{"id": "K1", "rubric": "model output is run with eval", "required_terms": ["eval", "output"], "locations": ["app/run.py::Runner.go"]}],
    }
    return Entry.model_validate(base | kw)


def _claim(file: str = "app/run.py", function: str = "Runner.go", text: str = "model output reaches eval") -> Claim:
    return Claim(file=file, function=function, line=None, text=text, quote="eval(x)", source_quote="", severity="high", verdict="holds", mode="core")


# ---------------------------------------------------------------- corpus


def test_corpus_rejects_short_commits_and_hand_keys_without_locations() -> None:
    with pytest.raises(ValidationError):
        _entry(pre_fix_commit="abc123")
    with pytest.raises(ValidationError):
        _entry(fix_commit=None, items=[{"id": "K1", "rubric": "r", "required_terms": ["t"]}])
    with pytest.raises(ValidationError):
        Corpus.model_validate({"entries": [_entry().model_dump(), _entry().model_dump()]})


def test_held_out_split_needs_release() -> None:
    corpus = Corpus(entries=[_entry(split="heldout"), _entry(id="e2")])
    with pytest.raises(HeldOutError):
        corpus.chosen("heldout", release=False)
    assert [e.id for e in corpus.chosen("heldout", release=True)] == ["e1"]
    with pytest.raises(HeldOutError):
        guard_split("heldout", False)


def test_draft_entries_are_not_chosen() -> None:
    corpus = Corpus(entries=[_entry(status="draft"), _entry(id="e2")])
    assert [e.id for e in corpus.chosen("dev", release=False)] == ["e2"]


# ---------------------------------------------------------------- keys

PRE = b'''import os


def helper(x):
    return x + 1


class Runner:
    def go(self, text):
        value = text.strip()
        return eval(value)

    def stop(self):
        return None


def tail(y):
    a = y
    return a
'''


def _tree(root: Path, files: dict[str, bytes]) -> Path:
    for rel, data in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data)
    return root


def test_keys_find_the_changed_method(tmp_path: Path) -> None:
    fix = PRE.replace(b"return eval(value)", b"return safe_eval(value)")
    pre = _tree(tmp_path / "pre", {"app/run.py": PRE})
    post = _tree(tmp_path / "fix", {"app/run.py": fix})
    assert changed_functions(pre, post) == ["app/run.py::Runner.go"]


def test_keys_insertions_inside_between_and_at_the_end_of_a_body(tmp_path: Path) -> None:
    fix = PRE.replace(b"        value = text.strip()\n", b"        check(text)\n        value = text.strip()\n")  # inside go
    fix = fix.replace(b"    return a\n", b"    return a\n    # unreachable\n    audit(a)\n")  # end of tail's body
    fix = fix.replace(b"\n\nclass Runner:", b"\n\ndef added():\n    pass\n\n\nclass Runner:")  # between two definitions
    pre = _tree(tmp_path / "pre", {"app/run.py": PRE})
    post = _tree(tmp_path / "fix", {"app/run.py": fix})
    assert changed_functions(pre, post) == ["app/run.py::<module>", "app/run.py::Runner.go", "app/run.py::tail"]


def test_keys_ignore_blank_lines_tests_and_new_files(tmp_path: Path) -> None:
    fix = PRE.replace(b"\n\n\nclass Runner:", b"\n\n\n\nclass Runner:")
    pre = _tree(tmp_path / "pre", {"app/run.py": PRE, "tests/test_run.py": b"def test_a():\n    assert 1\n"})
    post = _tree(tmp_path / "fix", {"app/run.py": fix, "tests/test_run.py": b"def test_a():\n    assert 2\n", "app/new.py": b"def n():\n    pass\n"})
    assert changed_functions(pre, post) == []


def test_keys_typescript(tmp_path: Path) -> None:
    src = b"export function load(p: string) {\n  return readFileSync(p);\n}\n\nexport function other() {\n  return 1;\n}\n"
    fix = src.replace(b"return readFileSync(p);", b"return readFileSync(resolveInside(p));")
    pre = _tree(tmp_path / "pre", {"src/load.ts": src})
    post = _tree(tmp_path / "fix", {"src/load.ts": fix})
    assert changed_functions(pre, post) == ["src/load.ts::load"]


# ---------------------------------------------------------------- scoring


def test_location_matching() -> None:
    assert at_location(_claim(), "app/run.py::Runner.go")
    assert not at_location(_claim(function="Runner.go.inner"), "app/run.py::Runner.go")
    assert not at_location(_claim(function="Runner.go"), "app/run.py::Runner")  # a class body change is not every method
    assert not at_location(_claim(function="Runner.go"), "app/run.py::<module>")  # an import change is not every function
    assert not at_location(_claim(function="Runner.gone"), "app/run.py::Runner.go")
    assert not at_location(_claim(file="app/other.py"), "app/run.py::Runner.go")
    assert at_location(_claim(file="pkg/metrics/a/b/template.py"), "pkg/metrics/*/template.py")
    assert at_location(_claim(function="<module>"), "app/run.py::<module>")


def test_clear_borderline_and_missed() -> None:
    e = _entry()
    clear = score_run([e], {"e1": [_claim()]}, {})
    assert clear.location_recall == 1.0 and clear.confirmed_recall == 1.0 and clear.pending == 0
    vague = _claim(text="this function is dangerous")
    border = score_run([e], {"e1": [vague]}, {})
    assert border.location_recall == 1.0 and border.confirmed_recall == 0.0 and border.pending == 1
    decided = score_run([e], {"e1": [vague]}, {decision_key("e1", "K1", vague): True})
    assert decided.confirmed_recall == 1.0 and decided.pending == 0
    elsewhere = score_run([e], {"e1": [_claim(file="app/other.py")]}, {})
    assert elsewhere.location_recall == 0.0


def test_a_failed_scan_counts_as_missed() -> None:
    s = score_run([_entry()], {"e1": None}, {})
    assert s.missing == ["e1"] and s.location_recall == 0.0


# ---------------------------------------------------------------- claims from scan outputs


def test_old_findings_get_their_enclosing_function(tmp_path: Path) -> None:
    src = _tree(tmp_path / "src", {"app/run.py": PRE})
    out = tmp_path / "out"
    out.mkdir()
    report = {"findings": [
        {"title": "eval", "message": "use of eval", "severity": "high", "evidence": {"file": "app/run.py", "start_line": 11}},
        {"title": "import", "message": "x", "severity": "low", "evidence": {"file": "app/run.py", "start_line": 1}},
    ], "hidden_findings": [{"title": "hidden", "evidence": {"file": "app/run.py", "start_line": 5}}]}
    (out / "report.json").write_text(json.dumps(report), encoding="utf-8")
    claims = old_claims(out, src)
    assert [(c.function, c.mode) for c in claims] == [("Runner.go", "old"), ("<module>", "old")]


def test_core_claims_are_the_surviving_ones(tmp_path: Path) -> None:
    doc = {"surviving_claims": [{"file": "a.py", "function": "f", "exploit": "x runs", "verdict_reason": "holds", "quote": "q",
                                 "source": {"kind": "model_output", "quote": "s"}, "severity": "high", "verdict": "holds"}],
           "refuted": [{"file": "b.py", "function": "g", "exploit": "y"}]}
    (tmp_path / "core-report.json").write_text(json.dumps(doc), encoding="utf-8")
    claims = core_claims(tmp_path)
    assert [c.location for c in claims] == ["a.py::f"] and claims[0].text == "x runs holds"


# ---------------------------------------------------------------- blind sample


def test_sample_is_blind_and_repeatable(tmp_path: Path) -> None:
    pool = [("runA", "e1", _claim(function=f"f{i}")) for i in range(30)] + [("runB", "e1", _claim(function=f"g{i}")) for i in range(30)]
    assert draw(pool, 25, 7) == draw(pool, 25, 7)
    picked = draw(pool, 25, 7)
    write_sample(picked, tmp_path / "sample.csv", tmp_path / "key.json")
    text = (tmp_path / "sample.csv").read_text(encoding="utf-8")
    header = text.splitlines()[0].split(",")
    assert header == COLUMNS
    for hidden in ("mode", "verdict", "severity", "confidence", "run"):
        assert hidden not in header
    assert "runA" not in text and "runB" not in text and "holds" not in text


def test_precision_from_labels(tmp_path: Path) -> None:
    picked = [("runA", "e1", _claim(function=f"f{i}")) for i in range(4)]
    write_sample(picked, tmp_path / "sample.csv", tmp_path / "key.json")
    rows = list(csv.DictReader((tmp_path / "sample.csv").open(encoding="utf-8")))
    for row, label in zip(rows, ["real", "false", "real", "unsure"]):
        row["label"] = label
    with (tmp_path / "sample.csv").open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=COLUMNS)
        w.writeheader()
        w.writerows(rows)
    result = precision(tmp_path / "sample.csv", tmp_path / "key.json")
    assert result["runA"]["precision"] == round(2 / 3, 3) and result["runA"]["unsure"] == 1


def test_stability() -> None:
    a = {"e1": [_claim(function="f"), _claim(function="g")]}
    b = {"e1": [_claim(function="g"), _claim(function="h")]}
    assert compare(a, b)["e1"]["locations_jaccard"] == round(1 / 3, 3)


# ---------------------------------------------------------------- fetch (no network)


def _targz(files: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        for name, data in files.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def test_fetch_pins_on_first_use_and_fails_on_mismatch(tmp_path: Path) -> None:
    data = _targz({"r-aaaa/app/run.py": PRE})
    pins, log = tmp_path / "pins.yaml", tmp_path / "fetch.log"
    urls: list[str] = []

    def opener(url: str) -> bytes:
        urls.append(url)
        return data

    dest = fetch_mod.fetch_commit("o/r", SHA1, opener=opener, root=tmp_path, pins_file=pins, log=log)
    assert dest == source_dir("o/r", SHA1, tmp_path) and (dest / "app/run.py").read_bytes() == PRE
    assert urls == [f"https://github.com/o/r/archive/{SHA1}.tar.gz"]
    assert load_pins(pins) == {f"o/r@{SHA1}": hashlib.sha256(data).hexdigest()}
    assert "OK" in log.read_text(encoding="utf-8")
    with pytest.raises(fetch_mod.FetchError, match="checksum mismatch"):
        fetch_mod.fetch_commit("o/r", SHA1, opener=lambda u: _targz({"r/x.py": b"evil"}), root=tmp_path, pins_file=pins, log=log, force=True)
    assert "HASH MISMATCH" in log.read_text(encoding="utf-8")
    assert (dest / "app/run.py").read_bytes() == PRE  # the pinned copy is untouched


def test_fetch_refuses_hosts_other_than_github() -> None:
    with pytest.raises(fetch_mod.FetchError):
        fetch_mod._check_url("https://example.com/o/r/archive/x.tar.gz")
    with pytest.raises(fetch_mod.FetchError):
        fetch_mod._check_url("http://github.com/o/r/archive/x.tar.gz")
    fetch_mod._check_url("https://codeload.github.com/o/r/tar.gz/x")


def test_unpack_refuses_paths_outside_the_folder(tmp_path: Path) -> None:
    with pytest.raises(tarfile.TarError):
        fetch_mod.unpack(_targz({"../escape.py": b"x"}), tmp_path / "dest")
    assert not (tmp_path / "escape.py").exists()


# ---------------------------------------------------------------- run (no real scan)


def test_run_records_cold_then_warm(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _tree(source_dir("o/r", SHA1, tmp_path), {"app/run.py": PRE})
    commands: list[list[str]] = []

    def fake_run(cmd: list[str], **kw: object) -> subprocess.CompletedProcess[str]:
        commands.append(cmd)
        out = Path(cmd[cmd.index("--out") + 1])
        (out / "cache").mkdir(exist_ok=True)
        (out / "core-report.json").write_text(json.dumps({"cost": {"total_usd": 0.01}, "stages": [], "surviving_claims": []}), encoding="utf-8")
        return subprocess.CompletedProcess(cmd, 1)

    monkeypatch.setattr(run_mod.subprocess, "run", fake_run)
    e = _entry()
    run_mod.run([e], "core", "r1", root=tmp_path, split="dev")
    run_mod.run([e], "core", "r2", root=tmp_path, warm_from="r1", split="dev")
    first, second = run_mod.load_run("r1", tmp_path), run_mod.load_run("r2", tmp_path)
    assert first["entries"][0]["cache"] == "cold" and second["entries"][0]["cache"] == "warm"
    assert first["entries"][0]["cost_usd"] == 0.01
    assert "--core" in commands[0] and "--max-cost" in commands[0]
    with pytest.raises(FileExistsError):
        run_mod.run([e], "core", "r1", root=tmp_path)


def test_run_reports_an_entry_that_was_not_fetched(tmp_path: Path) -> None:
    run_mod.run([_entry()], "core", "r1", root=tmp_path)
    rec = run_mod.load_run("r1", tmp_path)["entries"][0]
    assert rec["exit"] is None and "not fetched" in rec["error"]
