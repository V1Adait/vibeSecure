"""Operation nodes: the calls that do something a security reader cares about.

A call becomes a node when a reviewed knowledge pack (knowledge/*.yaml) says what the library
function does: an `LLMCall` for a model call, an `Operation` for `subprocess.run(...)`, and so on.
The function that makes the call invokes the node.

Which library function a call names is read from the syntax alone: the import that binds the name
and the chain written at the call (`import subprocess` + `subprocess.run(...)`; `from yaml import
load`; `client = OpenAI()` + `client.chat.completions.create(...)`), plus built-ins called without
an import (`eval`, `open`, `fetch`). Nothing is resolved through types, so a call made through a
value passed in from elsewhere is not seen here; the review areas do not depend on it (they also
cover the ways in and the code many files share).
"""

from collections import defaultdict
from dataclasses import dataclass, field
from typing import Any

from vibesecure.l1.filefacts import FileFacts
from vibesecure.l1.imports import RawImport
from vibesecure.l1.inventory import Inventory
from vibesecure.l1.knowledge import CONFIDENCE, Knowledge, KnowledgeEntry, load_knowledge
from vibesecure.l1.usage import UseSite
from vibesecure.schema.evidence import Evidence, ResolvedBy, SyntaxSpan
from vibesecure.schema.graph import Edge, EdgeType, Node, NodeType

OPERATIONS = frozenset({
    "llm_call", "embedding", "model_config", "tool_binding", "tool_definition", "agent_run",
    "prompt_build", "vector_query", "vector_write", "mcp_client", "mcp_server", "code_exec",
    "shell", "deserialize", "http_request", "db_read", "db_write", "file_read", "file_write",
    "secret_read", "auth_check", "route", "dependency", "queue", "log", "none",
    "validate", "sanitise", "authorize", "rate_limit", "sandbox", "crypto", "spawn_task", "lock", "atomic_op",
})  # fmt: skip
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
# What a reader worries about: an area is worth reasoning about when its code does one of these.
DANGEROUS = frozenset({
    "db_read", "db_write", "file_read", "file_write", "shell", "code_exec", "deserialize", "http_request", "mcp_client",
    "queue", "vector_query", "vector_write", "secret_read",
})  # fmt: skip
MODEL_OPS = frozenset({"llm_call", "agent_run"})
# OWASP Top 10 for Agentic Applications (2026): which risks a node of this operation can take part in.
OWASP_ASI: dict[str, list[str]] = {
    "llm_call": ["ASI01"], "prompt_build": ["ASI01"], "agent_run": ["ASI01", "ASI08", "ASI10"],
    "tool_binding": ["ASI02"], "tool_definition": ["ASI02"], "mcp_client": ["ASI02", "ASI04"],
    "mcp_server": ["ASI02", "ASI04"], "code_exec": ["ASI05"], "shell": ["ASI05"], "deserialize": ["ASI05"],
    "vector_write": ["ASI06"], "vector_query": ["ASI01", "ASI06"], "db_write": ["ASI06"], "file_write": ["ASI06"],
    "http_request": ["ASI02"], "secret_read": ["ASI03"], "auth_check": ["ASI03"], "queue": ["ASI07"], "log": ["ASI10"],
}  # fmt: skip
STDLIB_PY, STDLIB_NODE, GLOBAL_JS = "stdlib:python", "stdlib:node", "stdlib:js"


@dataclass
class OperationGraph:
    nodes: list[Node] = field(default_factory=list)
    edges: list[Edge] = field(default_factory=list)
    by_operation: dict[str, int] = field(default_factory=lambda: defaultdict(int))
    functions: set[str] = field(default_factory=set)  # ids of the functions that make these calls


def owner_id(file: str, symbol: str) -> str:
    return f"{file}::{symbol}"


def _tail(symbol: str) -> str:
    parts = [p for p in symbol.replace("()", "").split(".") if p]
    return ".".join(parts[-2:]) if parts else symbol


def symbols_for(imp: RawImport, use: UseSite) -> list[str]:
    """The library function a use names, as the packs spell it; several spellings when the syntax allows more than one."""
    spec = imp.specifier.removeprefix("node:")
    if not spec:
        return []
    rest = use.chain[len(use.name):] if use.chain and use.chain.startswith(use.name) else ""
    member = f"{spec}.{imp.imported_name}" if imp.form == "member" and imp.imported_name and imp.imported_name != "default" else None
    if use.via == "instance":  # `client = OpenAI()` then `client.x.y()`: a method of what the import made
        base = member or spec
        return [f"{base}(){rest}", f"{base}{rest}"]
    if member is not None:
        return [f"{member}{rest}"]
    local = imp.local_name or ""
    bound = local if imp.language == "python" and local == spec.split(".")[0] else spec  # `import os.path` binds `os`
    return [f"{bound}{rest}"]


def _evidence(file: str, first: int, last: int, start: int, end: int) -> Evidence:
    return Evidence(file=file, start_line=first, end_line=max(first, last), span=SyntaxSpan(node_type="call", start_byte=start, end_byte=end),
                    extraction_method="library call named by a knowledge pack (syntax)")  # fmt: skip


def build_operations(inventory: Inventory, facts: dict[str, FileFacts], package_ids: dict[str, str], knowledge: Knowledge | None = None) -> OperationGraph:
    kb = knowledge or load_knowledge(OPERATIONS)
    out = OperationGraph()
    by_binding = {(r.imp.file, r.index): r for r in inventory.imports}
    found: list[tuple[str, str, int, int, int, int, str, str, KnowledgeEntry, str | None]] = []  # file, owner symbol, lines, bytes, symbol, package, entry, package key
    for use in inventory.uses:
        if use.kind != "call":
            continue
        r = by_binding.get((use.file, use.binding))
        if r is None or r.origin not in ("third_party", "stdlib"):
            continue
        python = r.imp.language == "python"
        key = f"{r.ecosystem}:{r.package}" if r.origin == "third_party" and r.package else None
        package = key or (STDLIB_PY if python else STDLIB_NODE)
        for symbol in symbols_for(r.imp, use):
            entry = kb.match(package, symbol)
            if entry is not None:
                found.append((use.file, use.symbol, use.start_line, use.end_line, use.start_byte, use.end_byte, symbol, package, entry, key))
                break
    for file, ff in facts.items():
        bound = {r.imp.local_name for (f, _), r in by_binding.items() if f == file and r.imp.local_name}
        for call in ff.bare_calls:
            if call.name in bound:
                continue  # an import with the same name, not the built-in
            python = ff.language == "python"
            symbol = f"builtins.{call.name}" if python else ("new Function" if call.is_new and call.name == "Function" else call.name)
            package = STDLIB_PY if python else GLOBAL_JS
            entry = kb.match(package, symbol)
            if entry is not None:
                found.append((file, call.symbol, call.start_line, call.end_line, call.start_byte, call.end_byte, symbol, package, entry, None))
    counter: dict[str, int] = defaultdict(int)
    for file, owner, first, last, start, end, symbol, package, entry, key in sorted(found, key=lambda x: (x[0], x[4], x[6])):
        op = entry.operation
        if op not in NODE_TYPES:
            continue  # `none`: the packs say this call does nothing a reader worries about
        caller = owner_id(file, owner)
        base = f"{caller}#{op}:{_tail(symbol)}"
        counter[base] += 1
        node_id = base if counter[base] == 1 else f"{base}#{counter[base]}"
        attrs: dict[str, Any] = {
            "operation": op, "symbol": symbol, "package": package, "failure": entry.failure, "owasp_asi": OWASP_ASI.get(op, []),
            "labelled_by": f"knowledge pack ({entry.status})", "label_notes": [entry.why],
        }  # fmt: skip
        if entry.neutralises:
            attrs["neutralises"] = list(entry.neutralises)
        if entry.unsafe_args:
            attrs["unsafe_args"] = [a.model_dump() for a in entry.unsafe_args]
        ev = _evidence(file, first, last, start, end)
        confidence = round(CONFIDENCE[entry.status] * 0.9, 3)  # named by syntax, not by types
        out.nodes.append(Node(id=node_id, type=NODE_TYPES[op], name=_tail(symbol), evidence=ev, confidence=confidence, resolved_by=ResolvedBy.STATIC, attrs=attrs))
        out.by_operation[op] += 1
        out.functions.add(caller)
        out.edges.append(Edge(source=caller, target=node_id, type=EdgeType.INVOKES, evidence=ev, confidence=confidence, resolved_by=ResolvedBy.STATIC, attrs={"operation": op}))
        pkg = package_ids.get(key or "")
        if pkg is not None:
            out.edges.append(Edge(source=node_id, target=pkg, type=EdgeType.EGRESSES_TO if op == "http_request" else EdgeType.INVOKES, evidence=ev,
                                  confidence=confidence, resolved_by=ResolvedBy.STATIC))  # fmt: skip
    return out


__all__ = ["DANGEROUS", "MODEL_OPS", "NODE_TYPES", "OPERATIONS", "OperationGraph", "build_operations", "owner_id", "symbols_for"]
