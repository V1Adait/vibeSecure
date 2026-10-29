"""Harness nodes from labelled library calls.

Every call site whose library function the labelling stage tagged with an operation becomes one
node: an `LLMCall` for `llm.astream(...)`, an `Operation` for `subprocess.run(...)`, and so on. The
calling function invokes the node, and the node points at the package it goes through. Functions
handed to a tool decorator, a tool binding or an MCP server registration become `Tool` nodes.

Node ids follow the repo rule (file path plus symbol path, no line numbers): the caller's id, the
operation and the called symbol, plus an ordinal when one function makes the same call twice.
Each node carries the OWASP Top 10 for Agentic Applications (2026) risks it can take part in, so
coverage can be reported per risk.
"""

from collections import defaultdict
from dataclasses import dataclass, field
from typing import Any

from vibesecure.l1.callargs import call_arguments
from vibesecure.l1.labels import LabelResult, SymbolLabel
from vibesecure.l1.resolve import CodeGraph, ExternalCall
from vibesecure.schema.evidence import Evidence, ResolvedBy, SyntaxSpan
from vibesecure.schema.graph import Edge, EdgeType, Node, NodeType

NODE_TYPES: dict[str, NodeType] = {
    "llm_call": NodeType.LLM_CALL, "agent_run": NodeType.AGENT, "model_config": NodeType.MODEL_CONFIG,
    "prompt_build": NodeType.PROMPT, "vector_query": NodeType.VECTOR_STORE, "vector_write": NodeType.VECTOR_STORE,
    "mcp_client": NodeType.MCP_SERVER, "mcp_server": NodeType.MCP_SERVER, "log": NodeType.LOG_SINK,
    **{op: NodeType.OPERATION for op in (
        "embedding", "tool_binding", "tool_definition", "code_exec", "shell", "deserialize", "http_request",
        "db_read", "db_write", "file_read", "file_write", "secret_read", "auth_check", "queue",
        "validate", "sanitise", "authorize", "rate_limit", "sandbox", "crypto", "spawn_task", "lock", "atomic_op",
    )},
}  # fmt: skip
# How the operation node relates to the package it calls.
TO_PACKAGE: dict[str, EdgeType] = {
    "db_read": EdgeType.READS_FROM, "file_read": EdgeType.READS_FROM, "secret_read": EdgeType.READS_FROM,
    "db_write": EdgeType.WRITES_TO, "file_write": EdgeType.WRITES_TO, "vector_write": EdgeType.WRITES_TO,
    "vector_query": EdgeType.RETRIEVES_FROM, "http_request": EdgeType.EGRESSES_TO, "log": EdgeType.LOGS_TO,
}  # fmt: skip
TOOL_SOURCES = frozenset({"tool_definition", "tool_binding", "mcp_server"})

# OWASP Top 10 for Agentic Applications (2026): which risks a node of this operation can take part in.
OWASP_ASI: dict[str, list[str]] = {
    "llm_call": ["ASI01"], "prompt_build": ["ASI01"], "agent_run": ["ASI01", "ASI08", "ASI10"],
    "tool_binding": ["ASI02"], "tool_definition": ["ASI02"], "mcp_client": ["ASI02", "ASI04"],
    "mcp_server": ["ASI02", "ASI04"], "code_exec": ["ASI05"], "shell": ["ASI05"], "deserialize": ["ASI05"],
    "vector_write": ["ASI06"], "vector_query": ["ASI01", "ASI06"], "db_write": ["ASI06"], "file_write": ["ASI06"],
    "http_request": ["ASI02"], "secret_read": ["ASI03"], "auth_check": ["ASI03"], "queue": ["ASI07"],
    "log": ["ASI10"], "model_config": [], "embedding": [], "db_read": [], "file_read": [],
}  # fmt: skip


# A label the second opinion rejected (its confidence was lowered below this) makes no node: it is
# listed as doubtful instead, so it is neither trusted nor silently dropped.
MIN_LABEL_CONFIDENCE = 0.5


@dataclass
class OperationGraph:
    nodes: list[Node] = field(default_factory=list)
    edges: list[Edge] = field(default_factory=list)
    by_operation: dict[str, int] = field(default_factory=lambda: defaultdict(int))
    tools: int = 0
    doubtful: list[str] = field(default_factory=list)  # "package: symbol (operation, why)"


def _tail(symbol: str) -> str:
    parts = [p for p in symbol.replace("()", "").replace("[]", "").split(".") if p]
    return ".".join(parts[-2:]) if parts else symbol


def _evidence(ext: ExternalCall, method: str) -> Evidence:
    return Evidence(
        file=ext.file, start_line=ext.start_line, end_line=max(ext.start_line, ext.end_line),
        span=SyntaxSpan(node_type="call", start_byte=ext.start_byte, end_byte=ext.end_byte), extraction_method=method,
    )  # fmt: skip


def build_operations(code_graph: CodeGraph | None, labels: LabelResult, package_ids: dict[str, str]) -> OperationGraph:
    out = OperationGraph()
    if code_graph is None or not labels.labels:
        return out
    picked: list[tuple[ExternalCall, SymbolLabel]] = []
    doubtful: set[str] = set()
    for ext in code_graph.externals:
        label = labels.get(ext)
        if label is None or label.operation not in NODE_TYPES:
            continue
        if label.confidence < MIN_LABEL_CONFIDENCE:
            doubtful.add(f"{label.package}: {label.symbol} ({label.operation}; {'; '.join(label.notes) or 'low confidence'})")
            continue
        picked.append((ext, label))
    out.doubtful = sorted(doubtful)
    counter: dict[str, int] = defaultdict(int)
    tools_made: set[str] = set()
    for ext, label in sorted(picked, key=lambda p: (p[0].caller, p[0].start_byte, p[0].via)):
        base = f"{ext.caller}#{label.operation}:{_tail(ext.symbol)}"
        counter[base] += 1
        node_id = base if counter[base] == 1 else f"{base}#{counter[base]}"
        sure = 0.95 if ext.method == "types" and not ext.derived else 0.85
        attrs: dict[str, Any] = {
            "operation": label.operation, "symbol": ext.symbol, "package": label.package,
            "derived": ext.derived, "via": ext.via, "returns_external_data": label.returns_external_data,
            "data_arguments": list(label.data_arguments), "label_confidence": label.confidence,
            "owasp_asi": OWASP_ASI.get(label.operation, []),
            "labelled_by": f"knowledge pack ({label.knowledge_status})" if label.source == "knowledge" else label.model,
            "failure": label.failure,
        }  # fmt: skip
        if label.neutralises:
            attrs["neutralises"] = list(label.neutralises)
        if label.unsafe_args:
            attrs["unsafe_args"] = [a.model_dump() for a in label.unsafe_args]
        if label.second_opinion is not None:
            attrs["second_opinion"] = label.second_opinion
        if label.notes:
            attrs["label_notes"] = list(label.notes)
        if ext.function_args:
            attrs["functions_given"] = list(ext.function_args)
        site = code_graph.site_index.get((ext.file, ext.end_byte))
        if site is not None and (site.arguments or site.options):
            pf = code_graph.parsed.get(ext.file)
            attrs["arguments"] = call_arguments(site, pf.source if pf is not None else None)
        if label.operation in ("mcp_client", "mcp_server"):
            attrs["role"] = "client" if label.operation == "mcp_client" else "server"
        ev = _evidence(ext, f"labelled library call ({ext.method})")
        confidence = round(min(1.0, label.confidence) * sure, 3)
        by = ResolvedBy.STATIC if label.source == "knowledge" else ResolvedBy.MODEL
        out.nodes.append(
            Node(id=node_id, type=NODE_TYPES[label.operation], name=_tail(ext.symbol), evidence=ev,
                 confidence=confidence, resolved_by=by, attrs=attrs)  # fmt: skip
        )
        out.by_operation[label.operation] += 1
        out.edges.append(
            Edge(source=ext.caller, target=node_id, type=EdgeType.INVOKES, evidence=ev, confidence=confidence,
                 resolved_by=by, attrs={"operation": label.operation})  # fmt: skip
        )
        pkg = package_ids.get(ext.package or "")
        if pkg is not None:
            out.edges.append(
                Edge(source=node_id, target=pkg, type=TO_PACKAGE.get(label.operation, EdgeType.INVOKES), evidence=ev,
                     confidence=confidence, resolved_by=ResolvedBy.MODEL)  # fmt: skip
            )
        if label.operation in TOOL_SOURCES:
            for fn in ext.function_args:
                tool_id = f"{fn}#tool"
                if tool_id not in tools_made:
                    tools_made.add(tool_id)
                    out.tools += 1
                    out.nodes.append(
                        Node(id=tool_id, type=NodeType.TOOL, name=fn.split("::", 1)[-1], evidence=ev, confidence=confidence,
                             resolved_by=ResolvedBy.MODEL,
                             attrs={"function": fn, "registered_by": ext.symbol, "owasp_asi": ["ASI02"],
                                    "exposed_over": "mcp" if label.operation == "mcp_server" else "model"})  # fmt: skip
                    )
                    out.edges.append(Edge(source=tool_id, target=fn, type=EdgeType.INVOKES, evidence=ev,
                                          confidence=confidence, resolved_by=ResolvedBy.MODEL))  # fmt: skip
                out.edges.append(Edge(source=node_id, target=tool_id, type=EdgeType.DELEGATES_TO, evidence=ev,
                                      confidence=confidence, resolved_by=ResolvedBy.MODEL))  # fmt: skip
    return out
