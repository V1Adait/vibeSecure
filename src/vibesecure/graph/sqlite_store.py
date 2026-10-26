"""SQLite implementation of GraphStore (stdlib sqlite3).

Each row keeps the full pydantic JSON in `data`; the other columns exist so SQL path queries can
join and filter without parsing JSON.
"""

import sqlite3
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from pathlib import Path

from vibesecure.schema.finding import Finding
from vibesecure.schema.graph import Edge, EdgeType, Node, NodeType

_SCHEMA = """
CREATE TABLE IF NOT EXISTS nodes (
    id TEXT PRIMARY KEY, type TEXT NOT NULL, name TEXT NOT NULL, data TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS nodes_type ON nodes(type);
CREATE TABLE IF NOT EXISTS edges (
    source TEXT NOT NULL, target TEXT NOT NULL, type TEXT NOT NULL, data TEXT NOT NULL,
    PRIMARY KEY (source, target, type));
CREATE INDEX IF NOT EXISTS edges_target ON edges(target, type);
CREATE TABLE IF NOT EXISTS findings (
    id TEXT PRIMARY KEY, check_id TEXT NOT NULL, data TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS node_findings (
    node_id TEXT NOT NULL, finding_id TEXT NOT NULL, PRIMARY KEY (node_id, finding_id));
"""


class SqliteGraphStore:
    def __init__(self, path: Path | str = ":memory:") -> None:
        self._db = sqlite3.connect(str(path))
        self._db.executescript(_SCHEMA)
        self._batch_depth = 0

    @contextmanager
    def batch(self) -> Iterator[None]:
        self._batch_depth += 1
        try:
            yield
        finally:
            self._batch_depth -= 1
            if self._batch_depth == 0:
                self._db.commit()

    def _commit(self) -> None:
        # Outside a batch every write is committed at once; inside, once at the end.
        if self._batch_depth == 0:
            self._db.commit()

    def upsert_node(self, node: Node) -> None:
        self._db.execute(
            "INSERT OR REPLACE INTO nodes (id, type, name, data) VALUES (?, ?, ?, ?)",
            (node.id, node.type.value, node.name, node.model_dump_json()),
        )
        self._commit()

    def upsert_edge(self, edge: Edge) -> None:
        self._db.execute(
            "INSERT OR REPLACE INTO edges (source, target, type, data) VALUES (?, ?, ?, ?)",
            (edge.source, edge.target, edge.type.value, edge.model_dump_json()),
        )
        self._commit()

    def get_node(self, node_id: str) -> Node | None:
        row = self._db.execute("SELECT data FROM nodes WHERE id = ?", (node_id,)).fetchone()
        return Node.model_validate_json(row[0]) if row else None

    def nodes(self, node_type: NodeType | None = None) -> Iterator[Node]:
        if node_type is None:
            rows = self._db.execute("SELECT data FROM nodes ORDER BY id")
        else:
            rows = self._db.execute(
                "SELECT data FROM nodes WHERE type = ? ORDER BY id", (node_type.value,)
            )
        for (data,) in rows.fetchall():
            yield Node.model_validate_json(data)

    def edges(self, edge_type: EdgeType | None = None) -> Iterator[Edge]:
        if edge_type is None:
            rows = self._db.execute("SELECT data FROM edges ORDER BY source, target, type")
        else:
            rows = self._db.execute(
                "SELECT data FROM edges WHERE type = ? ORDER BY source, target",
                (edge_type.value,),
            )
        for (data,) in rows.fetchall():
            yield Edge.model_validate_json(data)

    def upsert_finding(self, finding: Finding) -> None:
        self._db.execute(
            "INSERT OR REPLACE INTO findings (id, check_id, data) VALUES (?, ?, ?)",
            (finding.id, finding.check_id, finding.model_dump_json()),
        )
        self._commit()

    def get_finding(self, finding_id: str) -> Finding | None:
        row = self._db.execute("SELECT data FROM findings WHERE id = ?", (finding_id,)).fetchone()
        return Finding.model_validate_json(row[0]) if row else None

    def attach_finding(self, node_id: str, finding_id: str) -> None:
        self._db.execute(
            "INSERT OR IGNORE INTO node_findings (node_id, finding_id) VALUES (?, ?)",
            (node_id, finding_id),
        )
        self._commit()

    def findings_for_node(self, node_id: str) -> list[str]:
        rows = self._db.execute(
            "SELECT finding_id FROM node_findings WHERE node_id = ? ORDER BY finding_id",
            (node_id,),
        )
        return [r[0] for r in rows.fetchall()]

    def query(self, sql: str, params: Sequence[object] = ()) -> list[tuple[object, ...]]:
        # query_only makes any write in a catalogue query fail instead of mutating the graph.
        self._db.execute("PRAGMA query_only = ON")
        try:
            return [tuple(r) for r in self._db.execute(sql, tuple(params)).fetchall()]
        finally:
            self._db.execute("PRAGMA query_only = OFF")

    def close(self) -> None:
        self._db.close()
