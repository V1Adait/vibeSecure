"""Runtime inputs (P3): environment variables and what each read does when one is missing."""

import sqlite3
from pathlib import Path

from vibesecure.graph.sqlite_store import SqliteGraphStore
from vibesecure.l0.coverage import list_files
from vibesecure.l1.pipeline import ModelSetup, run_l1
from vibesecure.l1.runtime_inputs import find_env_reads, group_env_inputs
from vibesecure.schema.graph import EdgeType, NodeType

PY = '''import os

API_KEY = os.environ["API_KEY"]  # fails loudly at startup; os.environ["IN_A_COMMENT"] is not code
DEBUG = os.getenv("DEBUG", "false")


def handler():
    token = os.getenv("STRIPE_SECRET")  # silently None when missing, read late
    region = os.environ.get("REGION", default="")
    return os.environ.get("SIGNING_KEY", "sk-live-DO-NOT-STORE")
'''
TS = '''export const model = process.env.MODEL_NAME ?? "gpt-x";
export function client() {
  return new Client(process.env["OPENAI_API_KEY"]!);
}
const base = (import.meta.env.VITE_URL) || "";
'''


def repo(tmp: Path) -> Path:
    root = tmp / "repo"
    (root / "tests").mkdir(parents=True)
    (root / "app.py").write_text(PY, encoding="utf-8")
    (root / "web.ts").write_text(TS, encoding="utf-8")
    (root / "tests" / "test_app.py").write_text('import os\nos.environ["ONLY_IN_TESTS"]\n', encoding="utf-8")
    (root / ".env.example").write_text("API_KEY=\nSTRIPE_SECRET=\n", encoding="utf-8")
    return root


def test_each_read_says_what_happens_when_the_value_is_missing(tmp_path: Path) -> None:
    root = repo(tmp_path)
    reads = {(r.name, r.file): r for r in find_env_reads(root, list_files(root))}
    assert set(n for n, _ in reads) == {"API_KEY", "DEBUG", "STRIPE_SECRET", "REGION", "SIGNING_KEY", "MODEL_NAME", "OPENAI_API_KEY", "VITE_URL"}
    k = reads[("API_KEY", "app.py")]
    assert (k.how, k.when_missing, k.at_startup) == ("index", "raises", True)
    s = reads[("STRIPE_SECRET", "app.py")]
    assert (s.how, s.when_missing, s.default, s.at_startup) == ("getenv", "empty", "none", False)
    assert reads[("REGION", "app.py")].default == "empty" and reads[("SIGNING_KEY", "app.py")].default == "literal"
    m = reads[("MODEL_NAME", "web.ts")]
    assert (m.how, m.when_missing, m.default, m.at_startup) == ("process.env", "default", "literal", True)
    o = reads[("OPENAI_API_KEY", "web.ts")]
    assert o.asserted and o.when_missing == "empty" and not o.at_startup
    assert reads[("VITE_URL", "web.ts")].default == "empty"  # through the parentheses


def test_variables_are_grouped_with_their_failure_facts_and_where_they_are_defined(tmp_path: Path) -> None:
    root = repo(tmp_path)
    inputs = {i.name: i for i in group_env_inputs(find_env_reads(root, list_files(root)), {"API_KEY": [".env.example"]})}
    a = inputs["API_KEY"]
    assert a.required and a.validated_at_startup and not a.empty_when_missing and a.defined_in == [".env.example"]
    s = inputs["STRIPE_SECRET"]
    assert s.secret_like and s.empty_when_missing and not s.required and s.attrs()["read_late"]
    assert inputs["OPENAI_API_KEY"].attrs()["asserted_unchecked"] and inputs["DEBUG"].has_default


def test_the_map_has_input_nodes_reads_input_edges_and_never_a_default_value(tmp_path: Path) -> None:
    root = repo(tmp_path)
    store = SqliteGraphStore(tmp_path / "graph.db")
    l1 = run_l1(root, list_files(root), store, None, models=ModelSetup(None, None, "m", "d", "no model"), fetch=None, work_dir=tmp_path / "w")
    node = store.get_node("input:env:STRIPE_SECRET")
    assert node is not None and node.type == NodeType.RUNTIME_INPUT and node.attrs["empty_when_missing"] is True
    edges = [e for e in store.edges() if e.type == EdgeType.READS_INPUT and e.target == "input:env:STRIPE_SECRET"]
    assert len(edges) == 1 and edges[0].source.endswith("handler") and edges[0].attrs["at_startup"] is False
    startup = [e for e in store.edges() if e.type == EdgeType.READS_INPUT and e.target == "input:env:API_KEY"]
    assert startup and startup[0].attrs["when_missing"] == "raises"
    assert {e.name for e in l1.env_inputs} >= {"API_KEY", "OPENAI_API_KEY"} and "ONLY_IN_TESTS" not in {e.name for e in l1.env_inputs}
    store.close()
    dump = "\n".join(str(row) for table in ("nodes", "edges") for row in sqlite3.connect(tmp_path / "graph.db").execute(f"SELECT * FROM {table}"))
    assert "sk-live-DO-NOT-STORE" not in dump and "gpt-x" not in dump  # only the kind of default is kept


def test_a_missing_value_the_code_tests_for_and_stops_on_is_handled_not_silently_empty(tmp_path: Path) -> None:
    (tmp_path / "a.py").write_text(
        "import os\n\n\ndef oidc():\n    req_token = os.environ.get('REQ_TOKEN')\n    req_url = os.environ.get('REQ_URL')\n    if not req_token or not req_url:\n        return None\n    return req_token\n\n\n"
        "def loose():\n    key = os.getenv('LOOSE_KEY')\n    if key:\n        print('have it')\n    return key\n\n\n"
        "def guarded():\n    secret = os.getenv('GUARDED_SECRET')\n    if secret is None:\n        raise RuntimeError('missing')\n    return secret\n",
        encoding="utf-8",
    )
    (tmp_path / "b.mjs").write_text("export function go() {\n  const token = process.env.GH_TOKEN;\n  if (!token) {\n    throw new Error('no token');\n  }\n  const other = process.env.OTHER;\n  return [token, other];\n}\n", encoding="utf-8")
    reads = {r.name: r.when_missing for r in find_env_reads(tmp_path, ["a.py", "b.mjs"])}
    assert reads == {"REQ_TOKEN": "checked", "REQ_URL": "checked", "LOOSE_KEY": "empty", "GUARDED_SECRET": "checked", "GH_TOKEN": "checked", "OTHER": "empty"}
    grouped = {i.name: i.empty_when_missing for i in group_env_inputs(find_env_reads(tmp_path, ["a.py", "b.mjs"]))}
    assert grouped["REQ_TOKEN"] is False and grouped["LOOSE_KEY"] is True  # a test that does not stop anything is not a check
