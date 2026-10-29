"""Entry points that are not routes, and command-line flags (no model)."""

from pathlib import Path

import pytest

from vibesecure.graph.sqlite_store import SqliteGraphStore
from vibesecure.l0.coverage import list_files
from vibesecure.l1.cli_inputs import find_cli_flags
from vibesecure.l1.inventory import build_inventory
from vibesecure.l1.launch import LaunchPoint, find_launch_points
from vibesecure.l1.pipeline import L1Result, ModelSetup, run_l1
from vibesecure.l1.resolve import CodeGraph, build_code_graph
from vibesecure.l1.resolvers.onpath import find_on_path
from vibesecure.schema.graph import EdgeType, NodeType

CLI = """\
import argparse
import functools

import notinstalled_lib

app = notinstalled_lib.App()


def helper(x):
    return x


@app.command("run")
def run_cmd(path):
    return helper(path)


@functools.lru_cache
def cached(x):
    return x


def deco(f):
    return f


@deco
def wrapped():
    return 1


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--target", required=True)
    p.add_argument("-k", "--api-key", default=None)
    p.add_argument("-v", "--verbose", action="store_true")
    p.add_argument("--mode", choices=["a", "b"], type=str)
    p.add_argument("path")
    p.add_argument("extra", nargs="?")
    args = p.parse_args()
    return helper(args.path)


if __name__ == "__main__":
    main()
"""

PYPROJECT = """\
[project]
name = "pkg"

[project.scripts]
mycli = "pkg.cli:main"

[project.entry-points."mygroup"]
plug = "pkg.cli:run_cmd"
"""

FILES = {
    "pyproject.toml": PYPROJECT,
    "pkg/__init__.py": "",
    "pkg/cli.py": CLI,
    "pkg/__main__.py": "from pkg.cli import main\n\nmain()\n",
    "setup.cfg": "[options.entry_points]\nconsole_scripts =\n    other = pkg.cli:helper\n",
    "tests/test_cli.py": "import notinstalled_lib\n\n\n@notinstalled_lib.fixture\ndef a_fixture():\n    return 1\n",
    "web/package.json": '{"name": "web", "bin": {"webcli": "./bin/cli.js"}}',
    "web/bin/cli.js": "function run() { return 1; }\nrun();\n",
}


def write(root: Path, files: dict[str, str]) -> Path:
    for rel, text in files.items():
        (root / rel).parent.mkdir(parents=True, exist_ok=True)
        (root / rel).write_bytes(text.encode())
    return root


def graph(root: Path, tmp: Path) -> CodeGraph:
    files = list_files(root)
    cg = build_code_graph(root, files, build_inventory(root, files), tmp / "work")
    assert cg is not None
    return cg


@pytest.fixture(scope="module")
def repo(tmp_path_factory: pytest.TempPathFactory) -> tuple[Path, CodeGraph, list[LaunchPoint]]:
    tmp = tmp_path_factory.mktemp("launch")
    root = write(tmp / "repo", FILES)
    cg = graph(root, tmp)
    return root, cg, find_launch_points(root, list_files(root), cg, [])


def kinds(points: list[LaunchPoint], function: str) -> set[str]:
    return {p.kind for p in points if p.function == function}


def test_manifest_scripts_and_plugin_entries_name_their_functions(repo: tuple[Path, CodeGraph, list[LaunchPoint]]) -> None:
    root, _, points = repo
    script = next(p for p in points if p.kind == "console_script" and p.function == "pkg/cli.py::main")
    assert script.file == "pyproject.toml" and "mycli = pkg.cli:main" in script.via and script.confidence == 0.95
    text = (root / "pyproject.toml").read_bytes()
    assert text[script.start_byte : script.end_byte] == b"pkg.cli:main" and script.line == 5
    assert "plugin_entry" in kinds(points, "pkg/cli.py::run_cmd")
    assert any(p.kind == "console_script" and p.function == "pkg/cli.py::helper" and p.file == "setup.cfg" for p in points)


def test_the_main_guard_marks_the_file_and_what_it_calls(repo: tuple[Path, CodeGraph, list[LaunchPoint]]) -> None:
    _, _, points = repo
    assert "main_guard" in kinds(points, "pkg/cli.py::<module>")
    guarded = [p for p in points if p.kind == "main_guard" and p.function == "pkg/cli.py::main"]
    assert guarded and guarded[0].via == "called inside the main guard"
    assert "module_main" in kinds(points, "pkg/__main__.py::<module>")


def test_a_function_a_third_party_library_was_given_is_registered(repo: tuple[Path, CodeGraph, list[LaunchPoint]]) -> None:
    _, _, points = repo
    registered = next(p for p in points if p.kind == "registered" and p.function == "pkg/cli.py::run_cmd")
    assert "decorated with notinstalled_lib.command" in registered.via and registered.confidence == 0.7


def test_standard_library_and_repo_decorators_are_not_entry_points(repo: tuple[Path, CodeGraph, list[LaunchPoint]]) -> None:
    _, _, points = repo
    functions = {p.function for p in points}
    assert "pkg/cli.py::cached" not in functions  # functools.lru_cache
    assert "pkg/cli.py::wrapped" not in functions  # the repo's own decorator
    assert "pkg/cli.py::deco" not in functions


def test_test_files_are_never_entry_points(repo: tuple[Path, CodeGraph, list[LaunchPoint]]) -> None:
    _, _, points = repo
    assert not any(p.function.startswith("tests/") for p in points)


def test_a_package_json_bin_file_is_an_entry(repo: tuple[Path, CodeGraph, list[LaunchPoint]]) -> None:
    _, _, points = repo
    (bin_point,) = [p for p in points if p.kind == "bin"]
    assert bin_point.function == "web/bin/cli.js::<module>" and "webcli = ./bin/cli.js" in bin_point.via


def test_the_same_point_is_listed_once_in_a_stable_order(repo: tuple[Path, CodeGraph, list[LaunchPoint]]) -> None:
    root, cg, points = repo
    again = find_launch_points(root, list_files(root), cg, [])
    assert again == points and len({(p.function, p.kind, p.via) for p in points}) == len(points)


def test_a_launch_point_is_an_entry_for_on_path_resolution(repo: tuple[Path, CodeGraph, list[LaunchPoint]]) -> None:
    _, cg, points = repo
    path = find_on_path(cg, [], points)
    assert path.relevant is not None and path.includes("pkg/cli.py::helper")  # main calls helper


def test_the_ids_do_not_move_when_lines_are_added_above(tmp_path: Path) -> None:
    root = write(tmp_path / "repo", {**FILES, "pkg/cli.py": "# one\n# two\n\n" + CLI})
    points = find_launch_points(root, list_files(root), graph(root, tmp_path), [])
    assert "console_script" in kinds(points, "pkg/cli.py::main") and "registered" in kinds(points, "pkg/cli.py::run_cmd")


# ------------------------------------------------------------------------------- command-line flags


def test_argparse_flags_are_read_with_their_properties(repo: tuple[Path, CodeGraph, list[LaunchPoint]]) -> None:
    _, cg, _ = repo
    by = {f.name: f for f in find_cli_flags(cg).flags}
    assert set(by) == {"--target", "--api-key", "--verbose", "--mode", "path", "extra"}
    assert by["--target"].required and not by["--target"].has_default and by["--target"].takes_value
    assert by["--api-key"].has_default and by["--api-key"].secret_like and by["--api-key"].names == ("-k", "--api-key")
    assert not by["--verbose"].takes_value  # store_true
    assert by["--mode"].has_choices and by["--mode"].type_text == "str"
    assert by["path"].positional and by["path"].required and not by["extra"].required  # nargs="?"


def test_parse_args_calls_are_found_per_file(repo: tuple[Path, CodeGraph, list[LaunchPoint]]) -> None:
    _, cg, _ = repo
    cli = find_cli_flags(cg)
    assert [c.caller for c in cli.parsers["pkg/cli.py"]] == ["pkg/cli.py::main"]


# --------------------------------------------------------------------------------------- the graph


@pytest.fixture(scope="module")
def scanned(tmp_path_factory: pytest.TempPathFactory) -> tuple[L1Result, SqliteGraphStore]:
    tmp = tmp_path_factory.mktemp("scan")
    root = write(tmp / "repo", FILES)
    store = SqliteGraphStore()
    l1 = run_l1(root, list_files(root), store, None, models=ModelSetup(None, None, "m", "n", "no key"), fetch=None, work_dir=tmp / "work")
    return l1, store


def entry_kinds(store: SqliteGraphStore, function: str) -> list[str] | None:
    node = store.get_node(function)
    assert node is not None
    entries = node.attrs.get("entry_points")
    if entries is None:
        return None
    assert isinstance(entries, list)
    return sorted(str(e["kind"]) for e in entries if isinstance(e, dict))


def test_function_nodes_say_how_they_are_started(scanned: tuple[L1Result, SqliteGraphStore]) -> None:
    _, store = scanned
    assert entry_kinds(store, "pkg/cli.py::main") == ["console_script", "main_guard"]
    assert entry_kinds(store, "pkg/cli.py::helper") == ["console_script"]
    assert entry_kinds(store, "pkg/cli.py::cached") is None


def test_flags_are_runtime_input_nodes_read_where_they_are_parsed(scanned: tuple[L1Result, SqliteGraphStore]) -> None:
    _, store = scanned
    key = store.get_node("input:cli:--api-key")
    assert key is not None and key.type == NodeType.RUNTIME_INPUT and key.attrs["kind"] == "cli_flag"
    assert key.attrs["secret_like"] is True and key.attrs["aliases"] == ["--api-key", "-k"]
    reads = {(e.source, e.target) for e in store.edges(EdgeType.READS_INPUT) if e.attrs.get("how") == "argparse parse_args"}
    assert ("pkg/cli.py::main", "input:cli:--target") in reads and ("pkg/cli.py::main", "input:cli:path") in reads


def test_the_scan_result_lists_them(scanned: tuple[L1Result, SqliteGraphStore]) -> None:
    l1, _ = scanned
    assert {p.kind for p in l1.launch_points} >= {"console_script", "main_guard", "registered", "bin", "plugin_entry"}
    assert len(l1.cli_inputs.flags) == 6
