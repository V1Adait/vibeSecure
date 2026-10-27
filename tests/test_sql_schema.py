"""Database schema from SQL migrations: pinned parser download, parse trees, RLS state, graph nodes.

Nothing here downloads or runs pglast. The parse trees in tests/data were produced by the real
pinned parser (pglast 8.7) on fixtures/supabase-rls.
"""

import hashlib
import io
import json
import subprocess
import zipfile
from pathlib import Path
from typing import Any

import pytest

import vibesecure.l1.sql.read as read_module
from tests.test_harness_js import decide
from tests.test_classify import Scripted
from vibesecure.graph.sqlite_store import SqliteGraphStore
from vibesecure.l0.binaries import BinaryError, ChecksumMismatch, UnsupportedPlatform
from vibesecure.l0.coverage import list_files
from vibesecure.l1.pipeline import L1Result, ModelSetup, run_l1
from vibesecure.l1.sql.pgbinary import PglastPin, WheelPin, _unpack, ensure_pglast, load_pin
from vibesecure.l1.sql.pgparse import parse_sql_files
from vibesecure.l1.sql.read import SchemaResult, read_schema
from vibesecure.l1.sql.schema import Schema, build_schema
from vibesecure.model.budget import Budget
from vibesecure.schema.graph import EdgeType, NodeType

ROOT = Path(__file__).resolve().parents[1]
FIXTURE = ROOT / "fixtures" / "supabase-rls"
RECORDED = json.loads((ROOT / "tests" / "data" / "pg_trees_rls.json").read_text(encoding="utf-8"))


def recorded_schema() -> Schema:
    sources = {f: (FIXTURE / f).read_text(encoding="utf-8") for f in RECORDED["files"]}
    return build_schema([(f, sources[f], RECORDED["results"][f]) for f in RECORDED["files"]])


# ------------------------------------------------------------------------------------ schema


def test_tables_rls_and_the_policy_that_was_dropped_and_replaced() -> None:
    s = recorded_schema()
    assert {t.key for t in s.tables.values() if t.kind == "table"} == {"public.profiles", "public.notes", "public.audit", "public.messages"}
    assert s.tables["public.notes"].rls_enabled is False and s.tables["public.profiles"].rls_enabled is True
    profiles = s.tables["public.profiles"]
    assert sorted(profiles.policies) == ["own profile", "update own"]  # "anyone can update" was dropped in the later migration
    own = profiles.policies["update own"]
    assert own.command == "update" and own.roles == ["public"] and own.using is not None and own.using.functions == ["auth.uid"] and not own.using.always_true
    assert own.check is not None and own.check.columns == ["id"]
    assert s.tables["public.notes"].columns == ["id", "user_id", "body", "pinned"]  # a later ALTER added a column


def test_an_always_true_policy_forced_rls_and_a_revoke() -> None:
    s = recorded_schema()
    messages = s.tables["public.messages"]
    assert messages.rls_forced is True
    open_insert = messages.policies["open insert"]
    assert open_insert.roles == ["anon"] and open_insert.using is None and open_insert.check is not None and open_insert.check.always_true
    audit = s.tables["public.audit"]
    assert audit.rls_enabled and not audit.policies and audit.revoked == {"anon", "authenticated"}  # RLS with no policy denies everything


def test_views_run_with_the_owners_rights_unless_security_invoker() -> None:
    s = recorded_schema()
    assert s.tables["public.note_titles"].kind == "view" and s.tables["public.note_titles"].security_invoker is False
    assert s.tables["public.safe_notes"].security_invoker is True


def test_a_file_that_does_not_parse_does_not_stop_the_others() -> None:
    good = RECORDED["results"][RECORDED["files"][0]]
    s = build_schema([("bad.sql", "create tabl", {"error": "syntax error at or near tabl"}), (RECORDED["files"][0], (FIXTURE / RECORDED["files"][0]).read_text(encoding="utf-8"), good)])
    assert "bad.sql" in s.errors and "public.notes" in s.tables


def test_find_uses_the_default_schema() -> None:
    s = recorded_schema()
    assert s.find("notes") is s.tables["public.notes"] and s.find("public.Notes") is s.tables["public.notes"] and s.find("nope") is None


# ---------------------------------------------------------------------------------- download


def wheel(files: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for name, data in files.items():
            z.writestr(name, data)
    return buf.getvalue()


def pin_for(data: bytes) -> PglastPin:
    return PglastPin(version="9.9", license="GPL-3.0-or-later", python="cp314",
                     platforms={"linux-x86_64": WheelPin(url="https://example.invalid/p.whl", sha256=hashlib.sha256(data).hexdigest(), size=len(data))})  # fmt: skip


def fetcher(data: bytes, calls: list[str]):  # type: ignore[no-untyped-def]
    def fetch(url: str, dest: Path) -> None:
        calls.append(url)
        dest.write_bytes(data)

    return fetch


GOOD = {"pglast/__init__.py": b"", "pglast/parser.cpython-314-x86_64-linux-gnu.so": b"native", "../evil.py": b"x", "/abs.py": b"x"}


def test_the_pinned_wheel_is_verified_unpacked_and_cached(tmp_path: Path) -> None:
    data = wheel(GOOD)
    calls: list[str] = []
    where = ensure_pglast(tmp_path, fetcher(data, calls), pin_for(data), "linux-x86_64")
    assert (where / "pglast" / "parser.cpython-314-x86_64-linux-gnu.so").read_bytes() == b"native"
    assert not (tmp_path / "evil.py").exists() and not (where.parent / "evil.py").exists()  # unsafe names are skipped
    assert ensure_pglast(tmp_path, fetcher(data, calls), pin_for(data), "linux-x86_64") == where and len(calls) == 1


def test_a_wheel_that_differs_from_the_pin_is_a_hard_failure(tmp_path: Path) -> None:
    with pytest.raises(ChecksumMismatch):
        ensure_pglast(tmp_path, fetcher(wheel({"pglast/x.py": b"tampered"}), []), pin_for(wheel(GOOD)), "linux-x86_64")
    assert not any((tmp_path / "bin" / "pglast" / "9.9" / "linux-x86_64" / "pglast").glob("*"))  # nothing was unpacked


def test_an_extension_changed_after_install_is_a_hard_failure(tmp_path: Path) -> None:
    data = wheel(GOOD)
    where = ensure_pglast(tmp_path, fetcher(data, []), pin_for(data), "linux-x86_64")
    (where / "pglast" / "parser.cpython-314-x86_64-linux-gnu.so").write_bytes(b"swapped")
    with pytest.raises(ChecksumMismatch):
        ensure_pglast(tmp_path, fetcher(data, []), pin_for(data), "linux-x86_64")


def test_unsupported_platform_and_missing_extension(tmp_path: Path) -> None:
    data = wheel(GOOD)
    with pytest.raises(UnsupportedPlatform):
        ensure_pglast(tmp_path, fetcher(data, []), pin_for(data), "plan9-mips")
    plain = wheel({"pglast/__init__.py": b""})
    with pytest.raises(BinaryError):
        ensure_pglast(tmp_path / "b", fetcher(plain, []), pin_for(plain), "linux-x86_64")


def test_the_shipped_pins_cover_the_platforms_of_python_3_14() -> None:
    pin = load_pin()
    assert pin.version == "8.7" and pin.license == "GPL-3.0-or-later" and pin.python == "cp314"
    assert set(pin.platforms) == {"windows-x86_64", "windows-aarch64", "linux-x86_64", "linux-aarch64", "darwin-x86_64", "darwin-aarch64"}
    assert all(p.url.startswith("https://files.pythonhosted.org/") and len(p.sha256) == 64 for p in pin.platforms.values())


def test_unpack_ignores_traversal(tmp_path: Path) -> None:
    archive = tmp_path / "a.whl"
    archive.write_bytes(wheel({"../../outside.txt": b"x", "ok/file.txt": b"y"}))
    _unpack(archive, tmp_path / "out")
    assert (tmp_path / "out" / "ok" / "file.txt").exists() and not (tmp_path / "outside.txt").exists()


# ------------------------------------------------------------------------------ parse worker


def done(stdout: str = "", code: int = 0, err: str = "") -> Any:
    return lambda cmd, stdin, timeout: subprocess.CompletedProcess(cmd, code, stdout, err)


def test_the_worker_gets_json_in_and_gives_json_out(tmp_path: Path) -> None:
    seen: list[Any] = []

    def run(cmd: list[str], stdin: str, timeout: float) -> Any:
        seen.append((cmd, json.loads(stdin)))
        return subprocess.CompletedProcess(cmd, 0, json.dumps({"a.sql": {"tree": {"stmts": []}}}), "")

    out, why = parse_sql_files({"a.sql": "select 1"}, tmp_path, run=run)
    assert out == {"a.sql": {"tree": {"stmts": []}}} and not why
    assert seen[0][0][1] == "-I" and seen[0][0][-1] == str(tmp_path) and seen[0][1] == {"a.sql": "select 1"}  # isolated interpreter, the SQL only as data


@pytest.mark.parametrize("run, expected", [(done("", 1, "ImportError: boom"), "failed"), (done("not json"), "unreadable"), (done("[1]"), "unreadable")])
def test_a_broken_worker_is_reported_not_raised(tmp_path: Path, run: Any, expected: str) -> None:
    out, why = parse_sql_files({"a.sql": "x"}, tmp_path, run=run)
    assert out == {} and expected in why


def test_a_worker_that_times_out_is_reported(tmp_path: Path) -> None:
    def run(cmd: list[str], stdin: str, timeout: float) -> Any:
        raise subprocess.TimeoutExpired(cmd, timeout)

    assert "did not run" in parse_sql_files({"a.sql": "x"}, tmp_path, run=run)[1]


# ------------------------------------------------------------------------------ reading files


def replay(files: dict[str, str], pglast_dir: Path, *a: Any, **k: Any) -> tuple[dict[str, Any], str]:
    return RECORDED["results"], ""


def test_nothing_is_downloaded_unless_a_sql_file_has_ddl(tmp_path: Path) -> None:
    (tmp_path / "data.sql").write_text("insert into t values (1);\n", encoding="utf-8")
    (tmp_path / "notes.md").write_text("create table x", encoding="utf-8")

    def never() -> Path:
        raise AssertionError("the parser must not be fetched")

    result = read_schema(tmp_path, list_files(tmp_path), never)
    assert result.files == [] and not result.note


def test_a_parser_that_cannot_be_fetched_leaves_a_note(tmp_path: Path) -> None:
    def offline() -> Path:
        raise BinaryError("download failed for https://files.pythonhosted.org/x")

    r = read_schema(FIXTURE, list_files(FIXTURE), offline)
    assert r.files and "not parsed" in r.note and not r.schema.tables
    assert "switched off" in read_schema(FIXTURE, list_files(FIXTURE), None).note


def test_the_files_are_applied_in_order(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setattr(read_module, "parse_sql_files", replay)
    r = read_schema(FIXTURE, list_files(FIXTURE), lambda: tmp_path)
    assert r.files == RECORDED["files"] and r.schema.tables["public.profiles"].policies.keys() == {"own profile", "update own"}
    assert r.summary().startswith("4 table(s), 1 without row-level security, 3 policy(ies), 1 always true, 2 view(s)")


# --------------------------------------------------------------------------- in the graph


@pytest.fixture(scope="module")
def mapped(tmp_path_factory: pytest.TempPathFactory) -> tuple[L1Result, SqliteGraphStore]:
    mp = pytest.MonkeyPatch()
    mp.setattr(read_module, "parse_sql_files", replay)
    try:
        store = SqliteGraphStore()
        l1 = run_l1(FIXTURE, list_files(FIXTURE), store, None, models=ModelSetup(Scripted(decide()), None, "test/model", "none", "t"),
                    budget=Budget(), fetch=None, work_dir=tmp_path_factory.mktemp("w"), pglast=lambda: Path("."))  # fmt: skip
    finally:
        mp.undo()
    return l1, store


def test_tables_and_policies_are_graph_nodes_with_stable_ids(mapped: tuple[L1Result, SqliteGraphStore]) -> None:
    _, store = mapped
    notes = store.get_node("table:public.notes")
    assert notes is not None and notes.type == NodeType.TABLE and notes.attrs["rls_enabled"] is False
    assert notes.attrs["api_roles"] == ["anon", "authenticated"] and notes.evidence.file.endswith("20240101000000_init.sql") and notes.evidence.start_line == 7
    audit = store.get_node("table:public.audit")
    assert audit is not None and audit.attrs["api_roles"] == [] and audit.attrs["rls_enabled"] is True  # revoked from both API roles
    policy = store.get_node("policy:public.messages/open insert")
    assert policy is not None and policy.type == NodeType.POLICY and policy.attrs["always_true"] is True and policy.attrs["roles"] == ["anon"]
    guarded = {(e.source, e.target) for e in store.edges(EdgeType.GUARDED_BY)}
    assert ("table:public.messages", "policy:public.messages/open insert") in guarded


def test_browser_code_that_queries_a_table_is_linked_to_it(mapped: tuple[L1Result, SqliteGraphStore]) -> None:
    _, store = mapped
    read = {(e.source, e.target) for e in store.edges(EdgeType.READS_FROM)}
    write = {(e.source, e.target) for e in store.edges(EdgeType.WRITES_TO)}
    assert ("app/page.tsx::loadNotes#db_read:from.select", "table:public.notes") in read  # a table with no RLS, read by the browser
    assert ("app/page.tsx::send#db_write:from.insert", "table:public.messages") in write
    op = store.get_node("app/page.tsx::loadNotes#db_read:from.select")
    assert op is not None and op.attrs["side"] == "browser"
    anon_key = store.get_node("env:NEXT_PUBLIC_SUPABASE_ANON_KEY")
    assert anon_key is not None and anon_key.attrs["exposed_to_browser"] is True  # the key the browser queries with


def test_the_summary_line(mapped: tuple[L1Result, SqliteGraphStore]) -> None:
    l1, _ = mapped
    assert "1 without row-level security" in l1.schema.summary() and not l1.schema.note
