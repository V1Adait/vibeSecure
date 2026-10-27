"""Prompts, context and memory: what each model call is given, and where it comes from.

For every model call, its prompt argument is traced back (content.py). Literal text written in the
repo becomes a `Prompt` node. Labelled reads (database rows, vector search results, files, web
responses, another model's output) are the call's context sources. A parameter nobody passes
(an entry point's input) is recorded for the untrusted-input stage.

Memory: a store whose contents reach a prompt and which the code also writes. The store is
identified by the table, collection or path named in the read and the write (taken from the SQL
or argument text); conversation history kept in a database table is the common case. Writing to
it and reading it back into a prompt is the shape memory poisoning (OWASP ASI06) needs.
"""

import re
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Any

from vibesecure.l1.harness.content import ContentTracer, Origin
from vibesecure.l1.labels import LabelResult
from vibesecure.l1.resolve.callgraph import CodeGraph, ExternalCall
from vibesecure.schema.evidence import Evidence, ResolvedBy, SyntaxSpan
from vibesecure.schema.graph import Edge, EdgeType, Node, NodeType

MIN_PROMPT_CHARS = 20
_NOT_PROSE = re.compile(  # SQL text, not instructions
    r"(?is)^[\s'\"frbu]*(select\s.+?\sfrom\s|insert\s+into\s|update\s+\w+\s+set\s|delete\s+from\s|with\s+\w+\s+as\s*\(|create\s+(table|index|view)\s|alter\s+table\s|drop\s+table\s)"
)
_SQL_READ = re.compile(r"(?i)\b(?:from|join)\s+([A-Za-z_][\w.]*)")
_SQL_WRITE = re.compile(r"(?i)\b(?:insert\s+into|update|delete\s+from|merge\s+into|upsert\s+into)\s+([A-Za-z_][\w.]*)")
_IDENT = re.compile(r"^[A-Za-z_][\w.\-/]{1,80}$")
_SQL_WORDS = frozenset({"select", "where", "set", "values", "the", "a", "an", "returning", "lateral", "unnest"})
READS = frozenset({"db_read", "vector_query", "file_read"})
WRITES = frozenset({"db_write", "vector_write", "file_write"})


@dataclass
class PromptResult:
    nodes: list[Node] = field(default_factory=list)
    edges: list[Edge] = field(default_factory=list)
    prompts: int = 0
    context_edges: int = 0
    memories: int = 0
    entry_inputs: dict[str, list[str]] = field(default_factory=dict)  # model call -> "def:param" with no callers


def _ev(file: str, line: int, start: int, end: int, method: str) -> Evidence:
    return Evidence(file=file, start_line=line, end_line=line, span=SyntaxSpan(node_type="expression", start_byte=start, end_byte=end), extraction_method=method)


def _argument(cg: CodeGraph, ext: ExternalCall, wanted: list[str]) -> tuple[int, int] | None:
    """Span of the prompt argument of a call: a named data argument, else the first positional."""
    site = next((s for s in cg.sites if s.file == ext.file and s.end_byte == ext.end_byte and not s.decorator), None)
    if site is None:
        return None
    plain = [a for a in site.arguments if a.keyword is None]
    for w in wanted:
        if w.isdigit() and int(w) < len(plain):
            return plain[int(w)].value.start_byte, plain[int(w)].value.end_byte
        named = next((a for a in site.arguments if a.keyword == w), None)
        if named is not None:
            return named.value.start_byte, named.value.end_byte
    for a in site.arguments:
        if a.keyword in ("messages", "prompt", "input", "contents", "content", "query", "text"):
            return a.value.start_byte, a.value.end_byte
    return (plain[0].value.start_byte, plain[0].value.end_byte) if plain else None


def _store_names(tracer: ContentTracer, cg: CodeGraph, ext: ExternalCall, operation: str) -> set[str]:
    """Tables, collections or paths a read or write names, from its first argument's text."""
    site = next((s for s in cg.sites if s.file == ext.file and s.end_byte == ext.end_byte and not s.decorator), None)
    if site is None:
        return set()
    names: set[str] = set()
    candidates = [a for a in site.arguments if a.keyword in (None, "collection_name", "query", "table", "path", "sql")][:2]
    for a in candidates:
        for o in tracer.trace(ext.file, ext.caller, a.value.start_byte, a.value.end_byte):
            if o.kind != "text":
                continue
            text = o.detail.strip("'\"` ")
            if operation.startswith("db_"):
                pattern = _SQL_WRITE if operation == "db_write" else _SQL_READ
                names |= {m.lower() for m in pattern.findall(o.detail) if m.lower() not in _SQL_WORDS}
            elif _IDENT.match(text):
                names.add(text)
    return names


def build_prompts(
    cg: CodeGraph,
    labels: LabelResult,
    op_nodes: dict[tuple[str, int], str],  # (file, call end byte) -> operation node id
    tracer: ContentTracer,
) -> PromptResult:
    out = PromptResult()
    calls = {(x.file, x.end_byte): x for x in cg.externals if not x.via == "decorator"}
    prompt_ids: dict[tuple[str, int, int], str] = {}
    per_scope: dict[str, int] = defaultdict(int)
    read_into: dict[tuple[str, str], set[str]] = defaultdict(set)  # (package, store) -> model call ids
    read_ops: dict[tuple[str, str], set[str]] = defaultdict(set)
    for (file, end), node_id in sorted(op_nodes.items()):
        ext = calls.get((file, end))
        label = labels.get(ext) if ext is not None else None
        if ext is None or label is None or label.operation not in ("llm_call", "agent_run", "embedding"):
            continue
        span = _argument(cg, ext, label.data_arguments)
        if span is None:
            continue
        origins = tracer.trace(file, ext.caller, span[0], span[1])
        for o in sorted(origins, key=lambda o: (o.file, o.start_byte)):
            if o.kind == "text" and len(o.detail.replace(" ", "")) >= MIN_PROMPT_CHARS and " " in o.detail.strip() and not _NOT_PROSE.match(o.detail):
                key = (o.file, o.start_byte, o.end_byte)
                if key not in prompt_ids:
                    per_scope[o.scope] += 1
                    pid = f"{o.scope}#prompt:{per_scope[o.scope]}"
                    prompt_ids[key] = pid
                    out.nodes.append(Node(
                        id=pid, type=NodeType.PROMPT, name=o.detail[:60], evidence=_ev(o.file, o.start_line, o.start_byte, o.end_byte, "prompt text traced from a model call"),
                        confidence=0.9, resolved_by=ResolvedBy.STATIC,
                        attrs={"excerpt": o.detail, "owasp_asi": ["ASI01"], "defined_in": o.scope},
                    ))  # fmt: skip
                    out.prompts += 1
                out.edges.append(Edge(source=node_id, target=prompt_ids[key], type=EdgeType.READS_FROM,
                                      evidence=_ev(o.file, o.start_line, o.start_byte, o.end_byte, "prompt flow"),
                                      confidence=0.85, resolved_by=ResolvedBy.STATIC, attrs={"role": "prompt"}))  # fmt: skip
            elif o.kind == "operation":
                source = op_nodes.get((o.file, o.end_byte))
                if source is not None and source != node_id:
                    out.edges.append(Edge(source=node_id, target=source, type=EdgeType.READS_FROM,
                                          evidence=_ev(o.file, o.start_line, o.start_byte, o.end_byte, "context flow"),
                                          confidence=0.8, resolved_by=ResolvedBy.STATIC,
                                          attrs={"role": "context", "operation": o.detail.split("|")[0]}))  # fmt: skip
                    out.context_edges += 1
                    op = o.detail.split("|")[0]
                    src_ext = calls.get((o.file, o.end_byte))
                    if op in READS and src_ext is not None:
                        for name in _store_names(tracer, cg, src_ext, op):
                            read_into[(src_ext.package or "", name)].add(node_id)
                            read_ops[(src_ext.package or "", name)].add(source)
            elif o.kind == "tool_result":
                out.edges.append(Edge(source=node_id, target=f"{o.detail}#tool", type=EdgeType.READS_FROM,
                                      evidence=_ev(o.file, o.start_line, o.start_byte, o.end_byte, "tool result flow"),
                                      confidence=0.8, resolved_by=ResolvedBy.STATIC,
                                      attrs={"role": "tool_result", "owasp_asi": ["ASI01"]}))  # fmt: skip
                out.context_edges += 1
            elif o.kind == "parameter":
                out.entry_inputs.setdefault(node_id, []).append(o.detail)
    # Memory: a store read into a prompt that the code also writes.
    by_id = {nid: calls[k] for k, nid in op_nodes.items() if k in calls}
    writes: dict[tuple[str, str], set[str]] = defaultdict(set)
    for (file, end), node_id in op_nodes.items():
        ext = calls.get((file, end))
        label = labels.get(ext) if ext is not None else None
        if ext is not None and label is not None and label.operation in WRITES:
            for name in _store_names(tracer, cg, ext, label.operation):
                writes[(ext.package or "", name)].add(node_id)
    for store_key in sorted(set(read_into) & set(writes)):
        package, name = store_key
        mid = f"memory:{package or 'repo'}/{name}"
        first = sorted(read_ops[store_key])[0]
        ext0 = by_id.get(first)
        ev = (Evidence(file=ext0.file, start_line=ext0.start_line, end_line=max(ext0.start_line, ext0.end_line),
                       span=SyntaxSpan(node_type="call", start_byte=ext0.start_byte, end_byte=ext0.end_byte),
                       extraction_method="store read into a prompt and written by the code")
              if ext0 is not None else Evidence(file=".", start_line=1, end_line=1, extraction_method="store name"))  # fmt: skip
        attrs: dict[str, Any] = {
            "store": name, "package": package, "read_into": sorted(read_into[store_key]), "written_by": sorted(writes[store_key]),
            "read_by": sorted(read_ops[store_key]), "owasp_asi": ["ASI06"],
        }  # fmt: skip
        out.nodes.append(Node(id=mid, type=NodeType.MEMORY, name=name, evidence=ev, confidence=0.75, resolved_by=ResolvedBy.STATIC, attrs=attrs))
        out.memories += 1
        for w in sorted(writes[store_key]):
            out.edges.append(Edge(source=w, target=mid, type=EdgeType.PERSISTS_TO, evidence=ev, confidence=0.75, resolved_by=ResolvedBy.STATIC))
        for r in sorted(read_ops[store_key]):
            out.edges.append(Edge(source=mid, target=r, type=EdgeType.INVOKES, evidence=ev, confidence=0.75, resolved_by=ResolvedBy.STATIC, attrs={"role": "read back"}))
        for m in sorted(read_into[store_key]):
            out.edges.append(Edge(source=m, target=mid, type=EdgeType.READS_FROM, evidence=ev, confidence=0.75, resolved_by=ResolvedBy.STATIC, attrs={"role": "memory"}))
    return out


__all__ = ["Origin", "PromptResult", "build_prompts"]
