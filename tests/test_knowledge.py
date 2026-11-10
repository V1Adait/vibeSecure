"""Reviewed library knowledge (D6) and the defence vocabulary (D5)."""

import importlib
from pathlib import Path
from typing import get_args

import pytest

from vibesecure.l1.knowledge import KnowledgeError, default_knowledge_dir, load_knowledge
from vibesecure.l1.labels import DEFINITIONS, Operation, SymbolLabelOut, label_symbols, LabelContext, summary

OPERATIONS = frozenset(get_args(Operation))
NEW_OPERATIONS = {"validate", "sanitise", "authorize", "rate_limit", "sandbox", "crypto", "spawn_task", "lock", "atomic_op"}


def pack(tmp: Path, text: str) -> Path:
    (tmp / "p.yaml").write_text(text, encoding="utf-8")
    return tmp


ENTRY = "version: 1\nentries:\n  - ecosystem: python-stdlib\n    symbols: [os.system]\n    operation: shell\n    why: runs a command\n"


# ------------------------------------------------------------------------------------ the vocabulary


def test_the_vocabulary_has_the_defence_and_concurrency_operations_each_defined() -> None:
    assert NEW_OPERATIONS <= OPERATIONS and NEW_OPERATIONS <= set(DEFINITIONS)
    assert "validation" not in DEFINITIONS["none"]  # validating is an operation now, not nothing
    out = SymbolLabelOut(id="S1", operation="sanitise", returns_external_data=False, data_arguments=[], confidence=0.9, neutralises=["html"], failure="raises")
    assert out.neutralises == ["html"] and out.failure == "raises"
    old = SymbolLabelOut.model_validate({"id": "S1", "operation": "shell", "returns_external_data": False, "data_arguments": [], "confidence": 0.9})
    assert old.failure == "unknown" and old.neutralises == []  # an answer recorded before these fields still validates


# ------------------------------------------------------------------------------------ the shipped packs


def test_the_shipped_packs_load_and_every_entry_is_a_checkable_claim() -> None:
    kb = load_knowledge(OPERATIONS)
    assert len(kb.entries) >= 30 and all(e.why.strip() and e.status == "drafted" for e in kb.entries)  # drafted until a person reviews them
    sanitisers = [e for e in kb.entries if e.operation == "sanitise"]
    assert sanitisers and all(e.neutralises for e in sanitisers)  # a sanitiser says what it makes safe
    checks = [e for e in kb.entries if e.operation == "auth_check"]
    assert checks and all(e.failure != "unknown" for e in checks)  # an identity check says what failure does
    assert {e.failure for e in checks} >= {"raises", "returns_false"}


def test_no_two_entries_claim_the_same_symbol_for_the_same_source() -> None:
    load_knowledge(OPERATIONS)  # raises KnowledgeError on a duplicate


def test_every_python_standard_library_symbol_in_the_pack_really_exists() -> None:
    kb = load_knowledge(OPERATIONS)
    missing = []
    for e in kb.entries:
        if e.ecosystem != "python-stdlib":
            continue
        for symbol in (s for s in e.symbols if "*" not in s):
            parts = symbol.split(".")
            for i in range(len(parts) - 1, 0, -1):  # the longest importable module prefix, then attributes
                try:
                    obj: object = importlib.import_module(".".join(parts[:i]))
                except ImportError:
                    continue
                try:
                    for attr in parts[i:]:
                        obj = getattr(obj, attr)
                except AttributeError:
                    continue
                break
            else:
                if symbol.split(".")[0] != "builtins" or not hasattr(__import__("builtins"), symbol.split(".", 1)[1]):
                    missing.append(symbol)
    assert missing == []


def test_the_facts_the_auth_cases_depend_on_are_in_the_pack() -> None:
    kb = load_knowledge(OPERATIONS)
    assert kb.match("pypi:pyjwt", "jwt.decode").failure == "raises"  # type: ignore[union-attr]
    assert kb.match("pypi:jwt", "jwt.decode").failure == "raises"  # type: ignore[union-attr]  # the import name alone, as the inventory may give it
    assert kb.match("pypi:bcrypt", "bcrypt.checkpw").failure == "returns_false"  # type: ignore[union-attr]  # ignoring the result protects nothing
    assert kb.match("npm:@supabase/supabase-js", "@supabase/supabase-js.createClient().auth.getUser").failure == "returns_false"  # type: ignore[union-attr]
    yaml_load = kb.match("pypi:yaml", "yaml.load")
    assert yaml_load is not None and yaml_load.unsafe_args[0].arg == "Loader" and "SafeLoader" in yaml_load.unsafe_args[0].values


# ------------------------------------------------------------------------------------ matching


def test_symbols_match_as_the_call_graph_emits_them(tmp_path: Path) -> None:
    kb = load_knowledge(OPERATIONS)
    assert kb.match("stdlib:_pickle", "_pickle.loads").operation == "deserialize"  # type: ignore[union-attr]
    assert kb.match("stdlib:node", "node:child_process.exec").operation == "shell"  # type: ignore[union-attr]
    assert kb.match("stdlib:node", "child_process.exec").operation == "shell"  # type: ignore[union-attr]  # with or without node:
    assert kb.match("stdlib:js", "eval").operation == "code_exec"  # type: ignore[union-attr]
    assert kb.match("pypi:requests", "requests.Session().post").operation == "http_request"  # type: ignore[union-attr]
    assert kb.match("pypi:pyyaml", "yaml.load") is not None and kb.match("pypi:py-yaml", "yaml.load") is None  # a different package is not trusted
    assert kb.match("npm:axios", "yaml.load") is None and kb.match("stdlib:js", "os.system") is None  # a symbol from another source never matches
    assert kb.match("stdlib:subprocess", "subprocess.fancy_new_function") is None  # unknown stays unknown


def test_the_most_specific_pattern_wins_and_an_exact_symbol_beats_a_pattern(tmp_path: Path) -> None:
    text = ("version: 1\nentries:\n"
            "  - {ecosystem: npm, packages: [lib], symbols: ['lib.*'], operation: log, why: any call}\n"
            "  - {ecosystem: npm, packages: [lib], symbols: ['lib.db.*'], operation: db_read, why: db calls}\n"
            "  - {ecosystem: npm, packages: [lib], symbols: ['lib.db.drop'], operation: db_write, why: this one}\n")  # fmt: skip
    kb = load_knowledge(OPERATIONS, pack(tmp_path, text))
    assert kb.match("npm:lib", "lib.other").operation == "log"  # type: ignore[union-attr]
    assert kb.match("npm:lib", "lib.db.query").operation == "db_read"  # type: ignore[union-attr]
    assert kb.match("npm:lib", "lib.db.drop").operation == "db_write"  # type: ignore[union-attr]


# ------------------------------------------------------------------------------------ a bad pack is an error, never skipped


@pytest.mark.parametrize("text, why", [
    ("version: 2\nentries: []\n", "expected `version: 1`"),
    ("version: 1\nentries:\n  - {ecosystem: pypi, symbols: [a.b], operation: shell, why: x}\n", "list the package names"),
    ("version: 1\nentries:\n  - {ecosystem: python-stdlib, packages: [x], symbols: [a.b], operation: shell, why: x}\n", "pypi and npm entries only"),
    ("version: 1\nentries:\n  - {ecosystem: python-stdlib, symbols: [a.b], operation: teleport, why: x}\n", "not an operation"),
    ("version: 1\nentries:\n  - {ecosystem: python-stdlib, symbols: [a.b], operation: shell}\n", "why"),
    ("version: 1\nentries:\n  - {ecosystem: python-stdlib, symbols: [a.b], operation: shell, why: x, surprise: 1}\n", "Extra inputs"),
    ("version: 1\nentries:\n  - {ecosystem: python-stdlib, symbols: [a.b], operation: shell, why: x}\n  - {ecosystem: python-stdlib, symbols: [a.b], operation: log, why: y}\n", "already claimed"),
    ("version: 1\nentries: [", "cannot be read"),
])  # fmt: skip
def test_a_broken_pack_fails_loudly(tmp_path: Path, text: str, why: str) -> None:
    with pytest.raises(KnowledgeError, match=why):
        load_knowledge(OPERATIONS, pack(tmp_path, text))


def test_the_pack_folder_ships_in_the_wheel_layout() -> None:
    assert default_knowledge_dir().name == "knowledge" and default_knowledge_dir().parent.name == "vibesecure"
    assert {p.name for p in default_knowledge_dir().glob("*.yaml")} >= {"python.yaml", "javascript.yaml"}


# ------------------------------------------------------------------------------------ labelling with no model


def test_a_scan_with_no_answers_still_labels_what_the_packs_cover(tmp_path: Path) -> None:
    from vibesecure.l0.coverage import list_files
    from vibesecure.l1.inventory import build_inventory
    from vibesecure.l1.resolve import build_code_graph

    root = tmp_path / "repo"
    root.mkdir()
    (root / "app.py").write_text(
        "import os, pickle, subprocess\nimport requests\nimport leftpadx\n\n\ndef f(raw, cmd):\n"
        "    subprocess.run(cmd, shell=True)\n    pickle.loads(raw)\n    requests.get(raw)\n    leftpadx.pad(raw)\n    os.getenv('A')\n",
        encoding="utf-8",
    )
    files = list_files(root)
    inventory = build_inventory(root, files)
    graph = build_code_graph(root, files, inventory, tmp_path / "w")
    result = label_symbols(graph, inventory, [], LabelContext(root=root))
    by_symbol = {k[1]: v for k, v in result.labels.items()}
    assert by_symbol["subprocess.run"].operation == "shell" and by_symbol["subprocess.run"].source == "knowledge"
    assert by_symbol["subprocess.run"].unsafe_args[0].arg == "shell" and by_symbol["subprocess.run"].confidence == 0.85  # drafted, not yet reviewed
    assert by_symbol["_pickle.loads"].failure == "raises" and by_symbol["requests.get"].returns_external_data
    assert "leftpadx.pad" not in by_symbol  # nothing in the pack: not guessed
    assert result.from_knowledge == len(result.labels) == 4 and result.from_agent == 0
    text = summary(result)
    assert "4 from knowledge packs, 0 by your coding agent" in text


def test_pack_labels_become_static_graph_nodes_that_carry_the_facts(tmp_path: Path) -> None:
    from vibesecure.graph.sqlite_store import SqliteGraphStore
    from vibesecure.l0.coverage import list_files
    from vibesecure.l1.pipeline import run_l1
    from vibesecure.schema.evidence import ResolvedBy

    root = tmp_path / "repo"
    root.mkdir()
    (root / "app.py").write_text("import html, subprocess\n\n\ndef f(raw, cmd):\n    subprocess.run(cmd, shell=True)\n    return html.escape(raw)\n", encoding="utf-8")
    store = SqliteGraphStore(tmp_path / "graph.db")
    run_l1(root, list_files(root), store, None, fetch=None, work_dir=tmp_path / "w")
    nodes = {n.attrs["operation"]: n for n in store.nodes() if "operation" in n.attrs}
    shell, clean = nodes["shell"], nodes["sanitise"]
    assert shell.resolved_by == ResolvedBy.STATIC and shell.attrs["labelled_by"] == "knowledge pack (drafted)"
    unsafe = shell.attrs["unsafe_args"]
    assert shell.attrs["failure"] == "returns_false" and isinstance(unsafe, list) and unsafe[0] == {
        "arg": "shell", "when": "true", "values": [], "why": "the command is run through a shell, so any untrusted part of it can inject commands"}
    assert clean.attrs["neutralises"] == ["html"] and clean.attrs["failure"] == "unknown"
    store.close()


def test_parsing_plain_data_is_not_deserialisation() -> None:
    text = "\n".join(p.read_text(encoding="utf-8") for p in default_knowledge_dir().glob("*.yaml"))
    for symbol in ("json.loads", "yaml.safe_load", "JSON.parse"):
        entry = next(block for block in text.split("  - ecosystem:") if symbol in block.split("operation:")[0])
        assert "operation: none" in entry, symbol
    assert "can run code while loading" in DEFINITIONS["deserialize"]
