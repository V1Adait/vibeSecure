import sqlite3
from pathlib import Path

import pytest

from tests.helpers import edge, finding, node
from vibesecure.graph.sqlite_store import SqliteGraphStore
from vibesecure.graph.traversal import reachable_from, to_networkx
from vibesecure.schema.graph import EdgeType, NodeType


def test_node_roundtrip_and_filter() -> None:
    store = SqliteGraphStore()
    store.upsert_node(node("a", NodeType.ENDPOINT))
    store.upsert_node(node("b", NodeType.TABLE))
    assert store.get_node("a") == node("a", NodeType.ENDPOINT)
    assert [n.id for n in store.nodes(NodeType.TABLE)] == ["b"]
    assert store.get_node("missing") is None


def test_persists_across_connections(tmp_path: Path) -> None:
    path = tmp_path / "g.db"
    first = SqliteGraphStore(path)
    first.upsert_node(node("a"))
    first.close()
    second = SqliteGraphStore(path)
    assert second.get_node("a") is not None
    second.close()


def test_finding_attached_to_node() -> None:
    store = SqliteGraphStore()
    f = finding()
    store.upsert_node(node("a"))
    store.upsert_finding(f)
    store.attach_finding("a", f.id)
    assert store.findings_for_node("a") == [f.id]
    assert store.get_finding(f.id) == f


def test_sql_recursive_path_query_and_read_only() -> None:
    store = SqliteGraphStore()
    for name in "abc":
        store.upsert_node(node(name))
    store.upsert_edge(edge("a", "b"))
    store.upsert_edge(edge("b", "c"))
    rows = store.query(
        "WITH RECURSIVE r(id) AS (SELECT 'a' UNION SELECT target FROM edges JOIN r ON source = r.id)"
        " SELECT id FROM r ORDER BY id"
    )
    assert rows == [("a",), ("b",), ("c",)]
    with pytest.raises(sqlite3.OperationalError):
        store.query("DELETE FROM nodes")
    assert store.get_node("a") is not None


def test_networkx_reachability_by_edge_type() -> None:
    store = SqliteGraphStore()
    for name in "abcd":
        store.upsert_node(node(name))
    store.upsert_edge(edge("a", "b", EdgeType.INVOKES))
    store.upsert_edge(edge("b", "c", EdgeType.WRITES_TO))
    store.upsert_edge(edge("c", "d", EdgeType.INVOKES))
    graph = to_networkx(store)
    assert reachable_from(graph, ["a"]) == {"b", "c", "d"}
    assert reachable_from(graph, ["a"], [EdgeType.INVOKES]) == {"b"}


def test_unscanned_reason_roundtrip() -> None:
    store = SqliteGraphStore()
    n = node("a").model_copy(update={"unscanned_reason": "vendored"})
    store.upsert_node(n)
    got = store.get_node("a")
    assert got is not None and got.unscanned_reason == "vendored"
    assert node("b").unscanned_reason is None
