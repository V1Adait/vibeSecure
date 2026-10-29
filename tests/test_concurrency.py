"""Concurrency: `spawns` edges and `SharedState` nodes with the writes to them (no model)."""

from pathlib import Path

import pytest
from pydantic import JsonValue

from vibesecure.graph.sqlite_store import SqliteGraphStore
from vibesecure.l0.coverage import list_files
from vibesecure.l1.pipeline import L1Result, ModelSetup, run_l1
from vibesecure.schema.graph import EdgeType, Node, NodeType

APP = """\
import asyncio
import threading
from concurrent.futures import ThreadPoolExecutor

CACHE = {}
COUNT = 0
LIMIT = 10
LOCK = threading.Lock()
pool = ThreadPoolExecutor(4)


class Registry:
    items = {}
    total = 0

    def add(self, key):
        self.items[key] = 1
        self.local = key

    @classmethod
    def bump(cls):
        cls.total += 1


def work(x):
    global COUNT
    COUNT += 1
    CACHE[x] = 1
    CACHE.setdefault("a", []).append(x)


def safe(x):
    with LOCK:
        CACHE[x] = 2


async def coro(x):
    CACHE.update({x: 3})


def not_shared(client, rows):
    CACHE = {}
    CACHE["x"] = 1
    rows.append(1)
    client.add(1)
    n = LIMIT + 1
    return n


async def main():
    t = threading.Thread(target=work, args=(1,))
    t.start()
    asyncio.create_task(coro(2))
    await asyncio.gather(coro(3), coro(4))
    pool.submit(safe, 5)
    await asyncio.to_thread(work, 6)
    Registry().add("k")
    Registry.bump()
"""


def scan(tmp_path: Path, files: dict[str, str]) -> tuple[L1Result, SqliteGraphStore]:
    root = tmp_path / "repo"
    for rel, text in files.items():
        (root / rel).parent.mkdir(parents=True, exist_ok=True)
        (root / rel).write_bytes(text.encode())
    store = SqliteGraphStore()
    l1 = run_l1(root, list_files(root), store, None, models=ModelSetup(None, None, "m", "n", "no key"), fetch=None, work_dir=tmp_path / "work")
    return l1, store


@pytest.fixture(scope="module")
def app(tmp_path_factory: pytest.TempPathFactory) -> tuple[L1Result, SqliteGraphStore]:
    return scan(tmp_path_factory.mktemp("conc"), {"app.py": APP})


def pairs(store: SqliteGraphStore, kind: EdgeType) -> set[tuple[str, str]]:
    return {(e.source, e.target) for e in store.edges(kind)}


def write_attrs(store: SqliteGraphStore, function: str, state: str) -> list[dict[str, JsonValue]]:
    return [e.attrs for e in store.edges(EdgeType.WRITES_TO) if (e.source, e.target) == (function, state)]


def node(store: SqliteGraphStore, node_id: str) -> Node:
    n = store.get_node(node_id)
    assert n is not None, node_id
    return n


def spawn_targets(store: SqliteGraphStore) -> dict[str, set[str]]:
    out: dict[str, set[str]] = {}
    for source, target in pairs(store, EdgeType.SPAWNS):
        out.setdefault(source, set()).add(target)
    return out


def test_spawn_calls_point_at_the_functions_they_start(app: tuple[L1Result, SqliteGraphStore]) -> None:
    _, store = app
    by_symbol = {
        str(store.get_node(op).attrs["symbol"]): targets  # type: ignore[union-attr]
        for op, targets in spawn_targets(store).items()
    }
    assert by_symbol["threading.Thread"] == {"app.py::work"}  # the constructor names the target
    assert by_symbol["concurrent.futures._base.Executor.submit"] == {"app.py::safe"}
    assert by_symbol["asyncio.threads.to_thread"] == {"app.py::work"}
    assert by_symbol["asyncio.tasks.create_task"] == {"app.py::coro"}  # a coroutine made in the argument
    assert by_symbol["asyncio.tasks.gather"] == {"app.py::coro"}
    assert "threading.Thread.start" not in by_symbol  # start() names nothing


def test_a_spawn_edge_says_how_the_target_was_found(app: tuple[L1Result, SqliteGraphStore]) -> None:
    _, store = app
    vias = {(e.attrs["how"], e.attrs["via"]) for e in store.edges(EdgeType.SPAWNS)}
    assert ("threading.Thread", "function argument") in vias and ("asyncio.tasks.create_task", "coroutine argument") in vias


def test_module_state_that_functions_write_becomes_shared_state(app: tuple[L1Result, SqliteGraphStore]) -> None:
    _, store = app
    cache = node(store, "state:app.py::CACHE")
    assert cache.type == NodeType.SHARED_STATE and cache.attrs["scope"] == "module" and cache.attrs["mutable_type"] == "container"
    assert cache.attrs["written_by"] == ["app.py::coro", "app.py::safe", "app.py::work"]
    count = node(store, "state:app.py::COUNT")
    assert count.attrs["mutable_type"] == "value" and count.attrs["written_by"] == ["app.py::work"]


def test_each_write_says_how_it_writes(app: tuple[L1Result, SqliteGraphStore]) -> None:
    _, store = app
    (both,) = write_attrs(store, "app.py::work", "state:app.py::CACHE")  # one edge per function and variable
    assert both["how"] == ["item_assignment", "method_call:setdefault"] and both["sites"] == 2
    assert write_attrs(store, "app.py::work", "state:app.py::COUNT")[0]["how"] == ["rebind"]
    assert write_attrs(store, "app.py::coro", "state:app.py::CACHE")[0]["how"] == ["method_call:update"]


def test_state_nobody_writes_and_local_lookalikes_are_not_shared(app: tuple[L1Result, SqliteGraphStore]) -> None:
    _, store = app
    assert store.get_node("state:app.py::LIMIT") is None  # read, never written
    assert store.get_node("state:app.py::LOCK") is None and store.get_node("state:app.py::pool") is None
    assert write_attrs(store, "app.py::not_shared", "state:app.py::CACHE") == []  # its own CACHE; rows and client are arguments


def test_a_write_under_a_lock_is_marked_and_one_without_is_not(app: tuple[L1Result, SqliteGraphStore]) -> None:
    _, store = app
    assert [a["locked"] for a in write_attrs(store, "app.py::safe", "state:app.py::CACHE")] == [True]
    assert all(a["locked"] is False for a in write_attrs(store, "app.py::work", "state:app.py::CACHE"))
    cache = node(store, "state:app.py::CACHE")
    assert cache.attrs["unlocked_concurrent_writers"] == 2  # work and coro; safe holds the lock


def test_writers_reachable_from_a_spawn_are_marked_concurrent(app: tuple[L1Result, SqliteGraphStore]) -> None:
    _, store = app
    (attrs,) = write_attrs(store, "app.py::safe", "state:app.py::CACHE")
    assert attrs["concurrent"] is True and attrs["reached_by"] == ["spawned: app.py::safe"]
    assert node(store, "state:app.py::CACHE").attrs["concurrent_writers"] == 3


def test_class_attributes_are_shared_but_instance_attributes_are_not(app: tuple[L1Result, SqliteGraphStore]) -> None:
    _, store = app
    items = node(store, "state:app.py::Registry.items")
    assert items.attrs["scope"] == "class" and items.attrs["written_by"] == ["app.py::Registry.add"]
    assert write_attrs(store, "app.py::Registry.add", "state:app.py::Registry.items")[0]["how"] == ["item_assignment"]
    total = node(store, "state:app.py::Registry.total")
    assert total.attrs["written_by"] == ["app.py::Registry.bump"]
    assert store.get_node("state:app.py::Registry.local") is None  # `self.local = key` is per object


def test_state_ids_do_not_move_when_lines_are_added_above(tmp_path: Path) -> None:
    _, first = scan(tmp_path / "a", {"app.py": APP})
    _, second = scan(tmp_path / "b", {"app.py": "# one\n# two\n\n" + APP})
    ids = lambda s: sorted(n.id for n in s.nodes(NodeType.SHARED_STATE))  # noqa: E731
    assert ids(first) == ids(second) and ids(first)
    assert pairs(first, EdgeType.SPAWNS) == pairs(second, EdgeType.SPAWNS)


def test_summary_counts_spawns_and_shared_variables(app: tuple[L1Result, SqliteGraphStore]) -> None:
    l1, _ = app
    assert l1.harness.counts["shared_state"] == 4 and l1.harness.counts["spawns"] >= 5
    assert "shared variable" in l1.harness.summary()


TS_APP = """\
let count = 0;
const cache = new Map<string, number>();
const config = { debug: false };
const LIMIT = 5;

export function bump(key: string) {
  count++;
  cache.set(key, 1);
  config.debug = true;
  return LIMIT;
}

export function local(key: string) {
  let count = 0;
  count++;
  const cache = new Map();
  cache.set(key, 1);
}
"""


def test_javascript_module_state_written_by_functions(tmp_path: Path) -> None:
    _, store = scan(tmp_path, {"lib.ts": TS_APP})
    names = {n.id for n in store.nodes(NodeType.SHARED_STATE)}
    assert names == {"state:lib.ts::count", "state:lib.ts::cache", "state:lib.ts::config"}
    assert write_attrs(store, "lib.ts::bump", "state:lib.ts::cache")[0]["how"] == ["method_call:set"]
    assert write_attrs(store, "lib.ts::bump", "state:lib.ts::count")[0]["how"] == ["rebind"]
    assert write_attrs(store, "lib.ts::bump", "state:lib.ts::config")[0]["how"] == ["attribute_assignment"]
    assert write_attrs(store, "lib.ts::local", "state:lib.ts::cache") == []  # shadowed by its own cache
    assert "locked" not in write_attrs(store, "lib.ts::bump", "state:lib.ts::count")[0]  # locks are not modelled in JS
