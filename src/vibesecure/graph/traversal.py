"""NetworkX helpers for traversals that are awkward in SQL (reachability, paths)."""

from collections.abc import Iterable

import networkx as nx

from vibesecure.graph.store import GraphStore
from vibesecure.schema.graph import EdgeType


def to_networkx(store: GraphStore) -> "nx.MultiDiGraph[str]":
    graph: nx.MultiDiGraph[str] = nx.MultiDiGraph()
    for node in store.nodes():
        graph.add_node(node.id, type=node.type.value, name=node.name)
    for edge in store.edges():
        graph.add_edge(edge.source, edge.target, key=edge.type.value, type=edge.type.value)
    return graph


def reachable_from(
    graph: "nx.MultiDiGraph[str]",
    sources: Iterable[str],
    edge_types: Iterable[EdgeType] | None = None,
) -> set[str]:
    """Nodes reachable from any source, optionally following only the given edge types."""
    view = graph
    if edge_types is not None:
        allowed = {t.value for t in edge_types}
        view = nx.subgraph_view(
            graph, filter_edge=lambda u, v, k: graph.edges[u, v, k]["type"] in allowed
        )
    found: set[str] = set()
    for source in sources:
        if source in view:
            found |= nx.descendants(view, source)
    return found
