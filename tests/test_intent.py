"""Tests as intent: what the repo's own tests expect of the functions they call (no model)."""

from pathlib import Path

import pytest

from vibesecure.graph.sqlite_store import SqliteGraphStore
from vibesecure.l0.coverage import list_files
from vibesecure.l1.inventory import build_inventory
from vibesecure.l1.intent import FunctionIntent, find_test_intent
from vibesecure.l1.pipeline import L1Result, ModelSetup, run_l1
from vibesecure.l1.resolve import CodeGraph, build_code_graph
from vibesecure.schema.graph import NodeType

AUTH = """\
class KeyMissing(Exception):
    pass


def check_key(key):
    if not key:
        raise KeyMissing("missing")
    return True


def is_admin(user):
    return user == "root"


def get_token():
    return "sk-live-abcdefghijklmnopqrstuv"


def never_tested():
    return 1
"""

PY_TESTS = """\
import pytest
import pkg.auth as auth
from pkg.auth import check_key, is_admin, get_token
from pkg import auth as auth_module


def test_raises_when_key_missing():
    with pytest.raises(KeyError, match="missing"):
        check_key("")


def test_accepts_a_valid_key():
    assert check_key("abc") is True


def test_admin_is_root():
    assert is_admin("root")
    assert not is_admin("bob")


def test_through_a_module_alias():
    assert auth.is_admin("x") == False
    assert auth_module.is_admin("y") != True


def test_only_calls():
    check_key("k")


def test_the_token_is_a_secret():
    assert get_token() == "sk-live-abcdefghijklmnopqrstuv"


def test_unknown_object_methods_are_not_followed(client):
    client.is_admin("z")


class TestStyles:
    def test_unittest_raises(self):
        self.assertRaises(ValueError, check_key, "x")

    def test_docstring_wins(self):
        \"\"\"A key of the wrong type is refused outright.\"\"\"
        assert is_admin(None) is False
"""

TS_LIB = """\
export function checkKey(key: string) {
  if (!key) throw new Error("missing");
  return true;
}

export function isAdmin(u: string) {
  return u === "root";
}
"""

TS_TESTS = """\
import { checkKey, isAdmin } from "../lib/auth";
import * as auth from "../lib/auth";

describe("auth", () => {
  it("throws when the key is missing", () => {
    expect(() => checkKey("")).toThrow("missing");
  });
  it("admin is root", () => {
    expect(isAdmin("root")).toBe(true);
    expect(isAdmin("x")).toBeFalsy();
    expect(isAdmin("y")).not.toBe(false);
  });
  test("rejects through a namespace import", async () => {
    await expect(auth.checkKey("")).rejects.toThrow();
  });
  it("just calls it", () => {
    checkKey("a");
  });
});
"""

FILES = {
    "pkg/__init__.py": "",
    "pkg/auth.py": AUTH,
    "tests/test_auth.py": PY_TESTS,
    "lib/auth.ts": TS_LIB,
    "tests/auth.test.ts": TS_TESTS,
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
def intent(tmp_path_factory: pytest.TempPathFactory) -> dict[str, FunctionIntent]:
    tmp = tmp_path_factory.mktemp("intent")
    root = write(tmp / "repo", FILES)
    return find_test_intent(root, list_files(root), graph(root, tmp))


def expects(intent: dict[str, FunctionIntent], function: str) -> dict[tuple[str, str], int]:
    return dict(intent[function].expects)


def test_a_test_inside_pytest_raises_says_the_function_raises(intent: dict[str, FunctionIntent]) -> None:
    e = expects(intent, "pkg/auth.py::check_key")
    assert e[("raises", "KeyError")] == 1
    assert ("raises", "ValueError") in e  # self.assertRaises(ValueError, check_key, "x")


def test_assertions_on_the_result_are_read_with_their_literal(intent: dict[str, FunctionIntent]) -> None:
    check = expects(intent, "pkg/auth.py::check_key")
    assert check[("returns", "True")] == 1  # assert check_key("abc") is True
    admin = expects(intent, "pkg/auth.py::is_admin")
    assert admin[("returns", "truthy")] == 1 and admin[("returns", "falsy")] == 1
    assert admin[("returns", "False")] == 2  # `== False` via a module alias, and `is False`
    assert admin[("returns", "not True")] == 1  # `!= True` via `from pkg import auth as auth_module`


def test_a_test_that_only_calls_is_counted_but_asserts_nothing(intent: dict[str, FunctionIntent]) -> None:
    check = intent["pkg/auth.py::check_key"]
    only = next(e for e in check.examples if e["test"] == "test_only_calls")
    assert only["expects"] == [{"kind": "calls"}]
    assert check.attrs()["tests"] == 4


def test_a_secret_looking_expected_value_is_redacted(intent: dict[str, FunctionIntent]) -> None:
    token = expects(intent, "pkg/auth.py::get_token")
    assert token == {("returns", "<redacted>"): 1}
    assert "sk-live" not in str(intent["pkg/auth.py::get_token"].attrs())


def test_the_authors_words_are_kept_verbatim_and_humanised(intent: dict[str, FunctionIntent]) -> None:
    examples = {e["test"]: e for e in intent["pkg/auth.py::check_key"].examples}
    assert examples["test_raises_when_key_missing"]["says"] == "raises when key missing"
    assert examples["test_raises_when_key_missing"]["file"] == "tests/test_auth.py" and examples["test_raises_when_key_missing"]["line"] == 7
    docstring = next(e for e in intent["pkg/auth.py::is_admin"].examples if e["test"] == "TestStyles.test_docstring_wins")
    assert docstring["says"] == "A key of the wrong type is refused outright."


def test_functions_no_test_calls_and_unknown_objects_are_absent(intent: dict[str, FunctionIntent]) -> None:
    assert "pkg/auth.py::never_tested" not in intent
    names = {t.rsplit("::", 1)[-1] for i in intent.values() for t in i.tests}
    assert "test_unknown_object_methods_are_not_followed" not in names  # client.is_admin(...): type unknown


def test_examples_that_assert_something_come_first(intent: dict[str, FunctionIntent]) -> None:
    examples = intent["pkg/auth.py::check_key"].attrs()["examples"]
    assert examples[0]["expects"] != [{"kind": "calls"}] and len(examples) <= 5


def test_typescript_expectations(intent: dict[str, FunctionIntent]) -> None:
    check = expects(intent, "lib/auth.ts::checkKey")
    assert check[("raises", '"missing"')] == 1 and check[("raises", "")] == 1  # toThrow("missing"); rejects.toThrow() through `auth.checkKey`
    assert ("calls", "") in check
    admin = expects(intent, "lib/auth.ts::isAdmin")
    assert admin == {("returns", "true"): 1, ("returns", "falsy"): 1, ("returns", "not false"): 1}
    says = {e["test"]: e["says"] for e in intent["lib/auth.ts::checkKey"].examples}
    assert says["throws when the key is missing"] == "throws when the key is missing"


def test_a_name_two_repo_files_share_is_not_guessed(tmp_path: Path) -> None:
    files = {"a.py": "def go():\n    return 1\n", "b.py": "def go():\n    return 2\n", "tests/test_x.py": "from c import go\n\n\ndef test_go():\n    assert go() == 1\n"}
    root = write(tmp_path / "repo", files)
    assert find_test_intent(root, list_files(root), graph(root, tmp_path)) == {}  # `c` is not a repo module


def test_ids_do_not_move_when_lines_are_added_above(tmp_path: Path) -> None:
    root = write(tmp_path / "repo", {**FILES, "pkg/auth.py": "# one\n# two\n\n" + AUTH})
    shifted = find_test_intent(root, list_files(root), graph(root, tmp_path))
    assert expects(shifted, "pkg/auth.py::check_key")[("raises", "KeyError")] == 1


@pytest.fixture(scope="module")
def scanned(tmp_path_factory: pytest.TempPathFactory) -> tuple[L1Result, SqliteGraphStore]:
    tmp = tmp_path_factory.mktemp("scan")
    root = write(tmp / "repo", FILES)
    store = SqliteGraphStore()
    l1 = run_l1(root, list_files(root), store, None, models=ModelSetup(None, None, "m", "n", "no key"), fetch=None, work_dir=tmp / "work")
    return l1, store


def test_the_function_node_carries_the_intent_and_tests_are_not_nodes(scanned: tuple[L1Result, SqliteGraphStore]) -> None:
    l1, store = scanned
    node = store.get_node("pkg/auth.py::check_key")
    assert node is not None and isinstance(node.attrs["test_intent"], dict) and node.attrs["test_intent"]["tests"] == 4
    assert store.get_node("pkg/auth.py::never_tested").attrs.get("test_intent") is None  # type: ignore[union-attr]
    # The intent lands on the code under test only. (A test function that uses a package directly, such as pytest,
    # already got a node from the use-site linking; that is older than this and carries no intent.)
    assert not any("test_intent" in n.attrs for n in store.nodes() if n.evidence.file.startswith("tests/"))
    assert all(n.type != NodeType.FUNCTION for n in store.nodes() if "test_intent" in n.attrs and n.evidence.file.startswith("tests/"))
    assert len(l1.test_intent) == 5
