from pathlib import Path

from vibesecure.cache.content_hash_cache import ContentHashCache
from vibesecure.l0.coverage import list_files
from vibesecure.l1.inventory import PackageState, build_inventory, is_test_path
from vibesecure.l1.manifests import parse_package_json, parse_pyproject, parse_requirements, parse_uv_lock


def make_repo(tmp_path: Path, files: dict[str, str]) -> Path:
    for rel, text in files.items():
        path = tmp_path / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    return tmp_path


PYPROJECT = """
[project]
name = "demo"
dependencies = ["anthropic>=1.0", "langchain-core", "unused-lib==2.0", "PyYAML", "agentkit"]
[project.optional-dependencies]
extras = ["extra-lib"]
[dependency-groups]
dev = ["pytest"]
"""

APP = """
import anthropic
import yaml
import tests_helper
from langchain_core.messages import HumanMessage
from shapely import geometry
import unused_import_lib
from typing import TYPE_CHECKING
if TYPE_CHECKING:
    import agentkit

client = anthropic.Anthropic()
msg = HumanMessage(content="hi")
data = yaml.safe_load("a: 1")
MODEL = "agentkit:fast"

def run(g: geometry.Point):
    return client.messages.create(model="m")
"""


def py_repo(tmp_path: Path) -> Path:
    return make_repo(
        tmp_path,
        {
            "pyproject.toml": PYPROJECT,
            "src/app.py": APP,
            "tests/test_app.py": "import pytest\nimport anthropic\n\ndef test_x():\n    assert anthropic\n",
            "tests/tests_helper.py": "X = 1\n",
            ".venv/Lib/site-packages/PyYAML-6.0.dist-info/METADATA": "Metadata-Version: 2.1\nName: PyYAML\nVersion: 6.0\nSummary: YAML parser and emitter for Python\n",
            ".venv/Lib/site-packages/PyYAML-6.0.dist-info/top_level.txt": "_yaml\nyaml\n",
        },
    )


def test_states_for_a_python_repo(tmp_path: Path) -> None:
    root = py_repo(tmp_path)
    inv = build_inventory(root, list_files(root))
    by = {p.key: p for p in inv.packages}
    assert by["pypi:anthropic"].state == PackageState.USED
    assert by["pypi:langchain-core"].state == PackageState.USED
    assert by["pypi:pyyaml"].state == PackageState.USED  # `yaml` mapped to PyYAML by installed metadata
    assert by["pypi:pyyaml"].installed is True and not by["pypi:pyyaml"].inferred_name
    assert by["pypi:unused-lib"].state == PackageState.DECLARED_ONLY
    assert by["pypi:agentkit"].state == PackageState.TYPE_ONLY  # only imported under TYPE_CHECKING
    assert by["pypi:pytest"].state == PackageState.IMPORTED_UNUSED  # imported in a test, never used
    assert by["pypi:pytest"].declared[0].scope == "dev"
    assert by["pypi:shapely"].undeclared is True and by["pypi:shapely"].inferred_name is True
    assert by["pypi:unused-import-lib"].state == PackageState.IMPORTED_UNUSED


def test_standard_library_and_repo_modules_are_not_packages(tmp_path: Path) -> None:
    root = py_repo(tmp_path)
    keys = {p.key for p in build_inventory(root, list_files(root)).packages}
    assert "pypi:typing" not in keys and "pypi:tests-helper" not in keys


def test_string_literal_marks_a_declared_only_package_as_possibly_loaded_by_name(tmp_path: Path) -> None:
    root = make_repo(
        tmp_path,
        {
            "pyproject.toml": '[project]\nname="x"\ndependencies=["agentkit", "other"]\n',
            "app.py": 'MODEL = "agentkit:fast"\n',
        },
    )
    by = {p.key: p for p in build_inventory(root, list_files(root)).packages}
    assert by["pypi:agentkit"].state == PackageState.DECLARED_ONLY
    assert by["pypi:agentkit"].possibly_dynamic is True
    assert by["pypi:other"].possibly_dynamic is False


def test_a_bare_string_is_not_evidence_of_loading_by_name(tmp_path: Path) -> None:
    root = make_repo(
        tmp_path,
        {
            "pyproject.toml": '[project]\nname="x"\ndependencies=["agentkit"]\n',
            "app.py": 'LABEL = "agentkit"\n',
        },
    )
    by = {p.key: p for p in build_inventory(root, list_files(root)).packages}
    assert by["pypi:agentkit"].possibly_dynamic is False


def test_hints_quote_the_place_that_names_the_package(tmp_path: Path) -> None:
    root = make_repo(
        tmp_path,
        {
            "pyproject.toml": '[project]\nname="x"\ndependencies=["langchain-openai", "agentkit", "plugin-a", "left-pad"]\n',
            "app.py": (
                "import importlib\n"
                'model = init_chat_model("openai:gpt-4")\n'
                'tool = make("agentkit")\n'
                'mod = importlib.import_module(f"plugin_{kind}")\n'
                'url = "http://left-pad"\n'
            ),
        },
    )
    by = {p.key: p for p in build_inventory(root, list_files(root)).packages}
    assert any("app.py:2" in h and "provider" in h for h in by["pypi:langchain-openai"].dynamic_hints)
    assert any("app.py:3" in h and "make(" in h for h in by["pypi:agentkit"].dynamic_hints)
    assert any("app.py:4" in h and "plugin_" in h for h in by["pypi:plugin-a"].dynamic_hints)
    assert by["pypi:left-pad"].possibly_dynamic is False  # a URL is not a package name


def test_a_bare_string_counts_when_the_repo_loads_modules_by_an_unreadable_name(tmp_path: Path) -> None:
    root = make_repo(
        tmp_path,
        {
            "pyproject.toml": '[project]\nname="x"\ndependencies=["agentkit"]\n',
            "app.py": 'import importlib\nNAMES = ["agentkit"]\nmod = importlib.import_module(config["m"])\n',
        },
    )
    by = {p.key: p for p in build_inventory(root, list_files(root)).packages}
    assert by["pypi:agentkit"].possibly_dynamic is True


def test_test_only_usage_is_flagged(tmp_path: Path) -> None:
    root = py_repo(tmp_path)
    by = {p.key: p for p in build_inventory(root, list_files(root)).packages}
    assert by["pypi:pytest"].test_only is True
    assert by["pypi:anthropic"].test_only is False  # also used in src/app.py


def test_typescript_repo_with_alias_and_node_builtins(tmp_path: Path) -> None:
    root = make_repo(
        tmp_path,
        {
            "package.json": '{"dependencies": {"ai": "^4", "react": "^18", "left-pad": "1"}, "devDependencies": {"vitest": "1"}}',
            "tsconfig.json": '{\n  "compilerOptions": {\n    /* alias */\n    "paths": { "@/*": ["./src/*"] },\n  }\n}\n',
            "src/lib/util.ts": "export const x = 1;\n",
            "src/app.ts": 'import { generateText } from "ai";\nimport { x } from "@/lib/util";\nimport fs from "node:fs";\nimport path from "path";\nimport leftPad from "left-pad";\n\nexport async function go() {\n  fs.readFileSync(path.join("a"));\n  return generateText({});\n}\n',
        },
    )
    inv = build_inventory(root, list_files(root))
    by = {p.key: p for p in inv.packages}
    assert by["npm:ai"].state == PackageState.USED
    assert by["npm:left-pad"].state == PackageState.IMPORTED_UNUSED
    assert by["npm:react"].state == PackageState.DECLARED_ONLY
    assert "npm:@/lib" not in by and "npm:fs" not in by and "npm:path" not in by


def test_vendored_code_is_not_analysed_but_its_metadata_is_read(tmp_path: Path) -> None:
    root = py_repo(tmp_path)
    (root / ".venv/Lib/site-packages/evil").mkdir(parents=True)
    (root / ".venv/Lib/site-packages/evil/__init__.py").write_text("import os\nimport smuggled_pkg\n")
    inv = build_inventory(root, list_files(root))
    assert all(".venv" not in r.imp.file for r in inv.imports)
    assert "pypi:smuggled-pkg" not in {p.key for p in inv.packages}


def test_syntax_errors_are_reported_not_fatal(tmp_path: Path) -> None:
    root = make_repo(tmp_path, {"broken.py": "import os\ndef (:\n"})
    inv = build_inventory(root, list_files(root))
    assert inv.syntax_error_files == ["broken.py"]


def test_cache_returns_identical_results_and_is_used(tmp_path: Path) -> None:
    root = py_repo(tmp_path / "repo")
    cache = ContentHashCache(tmp_path / "cache")
    files = list_files(root)
    first = build_inventory(root, files, cache)
    second = build_inventory(root, files, cache)
    assert first.model_dump() == second.model_dump()
    (root / "src/app.py").write_text("import anthropic\n")  # changed content must miss the cache
    (root / "tests/test_app.py").unlink()  # the other file that used it
    third = build_inventory(root, list_files(root), cache)
    assert {p.key: p.state for p in third.packages}["pypi:anthropic"] == PackageState.IMPORTED_UNUSED
    cache.close()


def test_manifest_parsers() -> None:
    py = {d.name: d for d in parse_pyproject(PYPROJECT, "pyproject.toml")}
    assert py["anthropic"].spec == ">=1.0" and py["anthropic"].scope == "prod"
    assert py["extra-lib"].scope == "optional" and py["pytest"].scope == "dev"
    req = {d.name: d for d in parse_requirements("# c\nrequests==2.31.0 ; python_version>'3'\n-r other.txt\nflask[async]>=2\n", "requirements-dev.txt")}
    assert req["requests"].version == "2.31.0" and req["requests"].scope == "dev"
    assert req["flask"].spec == ">=2"
    npm = {d.name: d for d in parse_package_json('{"dependencies":{"a":"1"},"devDependencies":{"b":"2"}}', "package.json")}
    assert npm["a"].scope == "prod" and npm["b"].scope == "dev"
    lock = parse_uv_lock(
        '[[package]]\nname="demo"\nversion="0"\nsource={editable="."}\ndependencies=[{name="anthropic"}]\n'
        '[[package]]\nname="anthropic"\nversion="1.2"\n[[package]]\nname="httpx"\nversion="0.2"\n',
        "uv.lock",
    )
    by = {d.name: d for d in lock}
    assert by["anthropic"].direct is True and by["httpx"].direct is False


def test_is_test_path() -> None:
    assert is_test_path("tests/test_a.py") and is_test_path("src/a.test.ts") and is_test_path("conftest.py")
    assert not is_test_path("src/app.py")
