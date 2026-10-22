from vibesecure.schema.evidence import Evidence, ResolvedBy, SyntaxSpan
from vibesecure.schema.finding import Finding, FixType, Layer, Severity, stable_finding_id
from vibesecure.schema.graph import Edge, EdgeType, Node, NodeType


def evidence(start_line: int = 1, file: str = "app/api/route.ts") -> Evidence:
    return Evidence(
        file=file,
        start_line=start_line,
        end_line=start_line + 2,
        span=SyntaxSpan(node_type="function_declaration", start_byte=10, end_byte=90),
        extraction_method="test",
    )


def node(node_id: str, node_type: NodeType = NodeType.FUNCTION) -> Node:
    return Node(
        id=node_id,
        type=node_type,
        name=node_id,
        evidence=evidence(),
        confidence=1.0,
        resolved_by=ResolvedBy.STATIC,
    )


def edge(source: str, target: str, edge_type: EdgeType = EdgeType.INVOKES) -> Edge:
    return Edge(
        source=source,
        target=target,
        type=edge_type,
        evidence=evidence(),
        confidence=1.0,
        resolved_by=ResolvedBy.STATIC,
    )


def finding(start_line: int = 1, node_ids: list[str] | None = None) -> Finding:
    ids = node_ids if node_ids is not None else ["endpoint:/api/chat"]
    ev = evidence(start_line)
    return Finding(
        id=stable_finding_id("route-no-auth", ev.file, ids),
        check_id="route-no-auth",
        layer=Layer.L2,
        severity=Severity.HIGH,
        confidence=0.9,
        title="t",
        message="m",
        source_tool="vibesecure",
        evidence=ev,
        node_ids=ids,
        fix_type=FixType.GENERATED,
        needs_verification=False,
    )
