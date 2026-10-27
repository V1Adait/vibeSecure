"""Untrusted data and where it goes: Source nodes and `passes_untrusted_to` edges.

A source is data an attacker, a model or the outside world controls:
- request input: the parameters of a route handler (minus the response and `next`, and anything the
  framework injects as a dependency); trust `attacker`, narrowed by the route's guards in L2
- tool input: the parameters of a tool function, chosen by the model; trust `model`
- model output, web content, retrieved documents, MCP responses, file contents: the results of
  labelled calls; trust `model` or `external`

A sink is a labelled operation that does damage with data it is given (a database or file write,
a shell or code run, an outbound request, a model call, ...). For each sink the arguments that
carry data are traced backwards with the content tracer; each source reached gets an edge to the
sink. Nothing here models validation or sanitising: the path is recorded and the L2 check judges it.
"""

from dataclasses import dataclass, field
from importlib import resources
from typing import Any

import yaml

from vibesecure.l1.endpoints import EndpointDef
from vibesecure.l1.harness.content import ContentTracer, Origin
from vibesecure.l1.harness.guards import _function_node, _handed, _identifiers
from vibesecure.l1.resolve.callgraph import CodeGraph, ExternalCall
from vibesecure.l1.resolve.structure import CallSite
from vibesecure.schema.evidence import Evidence, ResolvedBy, SyntaxSpan
from vibesecure.schema.graph import Edge, EdgeType, Node, NodeType

OWASP = {"request": ["ASI01"], "tool_input": ["ASI02"], "model_output": ["ASI01", "ASI02"]}
PROMPT_KEYS = ("system", "messages", "prompt", "input", "contents", "content", "query", "text")


@dataclass
class FlowResult:
    nodes: list[Node] = field(default_factory=list)
    edges: list[Edge] = field(default_factory=list)
    sources: int = 0
    flows: int = 0
    by_kind: dict[str, int] = field(default_factory=dict)  # source kind -> flows


@dataclass(frozen=True)
class Sink:
    node_id: str
    operation: str
    call: ExternalCall
    data_arguments: tuple[str, ...]


def config() -> dict[str, Any]:
    data = yaml.safe_load(resources.files("vibesecure.l1.conventions").joinpath("sources.yaml").read_text(encoding="utf-8"))
    return data if isinstance(data, dict) else {}


def _site(cg: CodeGraph, ext: ExternalCall) -> CallSite | None:
    return next((s for s in cg.sites if s.file == ext.file and s.end_byte == ext.end_byte and not s.decorator), None)


def _sink_spans(cg: CodeGraph, sink: Sink) -> list[tuple[int, int]]:
    """Spans of the arguments that carry data into a sink. A model call: its labelled data
    arguments, else its prompt keys (the model, tools and settings are not data). Anything else
    (a database or file write, a command, a request): every argument, because the label names the
    SQL text or the path while the values are in the other arguments."""
    site = _site(cg, sink.call)
    if site is None:
        return []
    if sink.operation in ("llm_call", "agent_run"):
        plain = [a for a in site.arguments if a.keyword is None]
        picked = []
        for w in sink.data_arguments:
            arg = plain[int(w)] if w.isdigit() and int(w) < len(plain) else site.named(w)
            if arg is not None and arg not in picked:
                picked.append(arg)
        if not picked:
            picked = [a for a in (*site.arguments, *site.options) if a.keyword in PROMPT_KEYS]
    else:
        picked = [*site.arguments, *site.options]
    return [(a.value.start_byte, a.value.end_byte) for a in picked if a.value.type != "definition"]


def _dependency_params(cg: CodeGraph, handler: str) -> set[str]:
    """Names of a Python handler's parameters the framework fills in (`user = Depends(get_user)`)."""
    node, d = _function_node(cg, handler), cg.definitions.get(handler)
    params = node.child_by_field_name("parameters") if node is not None else None
    pf = cg.parsed.get(d.file) if d is not None else None
    if params is None or pf is None or d is None:
        return set()
    aliases = {
        s.target_name for fs in cg.structures.values() for s in fs.stores
        if s.target_kind == "name" and s.scope.endswith("::<module>") and _handed(cg, s.file, s.value.start_byte, s.value.end_byte)
    }  # fmt: skip
    out: set[str] = set()
    for p in params.named_children:
        name = p.child_by_field_name("name") or next((c for c in p.named_children if c.type == "identifier"), None)
        if name is None:
            continue
        if _handed(cg, d.file, p.start_byte, p.end_byte) or (_identifiers(p, pf.source) & aliases):
            out.add(pf.text(name))
    return out


def build_flows(
    cg: CodeGraph,
    sinks: list[Sink],
    op_nodes: dict[tuple[str, int], str],  # (file, call end byte) -> operation node id
    endpoints: list[EndpointDef],
    tool_functions: dict[str, str],  # tool function id -> tool node id
    tracer: ContentTracer,
) -> FlowResult:
    cfg = config()
    skipped = set(cfg.get("handler_params_skipped", []))
    source_ops: dict[str, dict[str, str]] = cfg.get("source_operations", {})
    handlers = {(ep.handler_id or f"{ep.file}::{ep.handler}"): ep for ep in endpoints}
    dependencies = {
        h: _dependency_params(cg, h) for h in handlers
        if h in cg.definitions and cg.parsed[cg.definitions[h].file].language == "python"
    }  # fmt: skip
    res = FlowResult()
    made: dict[str, Node] = {}
    seen_edges: set[tuple[str, str]] = set()

    def source_for(o: Origin) -> tuple[str, str, str, str | None] | None:
        """(node id, kind, trust, producer node id) for an origin that is a source, else None."""
        if o.kind == "parameter":
            func, _, name = o.detail.rpartition(":")
            if name in skipped or name in dependencies.get(func, ()):
                return None
            if func in handlers:
                return f"{func}#source:{name}", "request", "attacker", func
            if func in tool_functions:
                return f"{func}#source:{name}", "tool_input", "model", tool_functions[func]
            return None
        if o.kind == "operation":
            spec = source_ops.get(o.detail.split("|")[0])
            node_id = op_nodes.get((o.file, o.end_byte))
            if spec is not None and node_id is not None:
                return f"{node_id}#source", spec["kind"], spec["trust"], node_id
        return None

    for sink in sorted(sinks, key=lambda s: s.node_id):
        ev = Evidence(
            file=sink.call.file, start_line=sink.call.start_line, end_line=max(sink.call.start_line, sink.call.end_line),
            span=SyntaxSpan(node_type="call", start_byte=sink.call.start_byte, end_byte=sink.call.end_byte),
            extraction_method="untrusted data traced to a labelled call",
        )  # fmt: skip
        for start, end in _sink_spans(cg, sink):
            for o in sorted(tracer.trace(sink.call.file, sink.call.caller, start, end), key=lambda o: (o.file, o.start_byte, o.detail)):
                found = source_for(o)
                if found is None:
                    continue
                sid, kind, trust, producer = found
                if producer == sink.node_id:
                    continue  # a call result is not its own input
                if sid not in made:
                    parameter = o.detail.rpartition(":")[2]
                    label = sid.rsplit("#source", 1)[0].rsplit("::", 1)[-1]
                    name = f"{label} {parameter}" if kind in ("request", "tool_input") else label
                    oev = Evidence(
                        file=o.file, start_line=o.start_line, end_line=o.start_line,
                        span=SyntaxSpan(node_type="parameter" if o.kind == "parameter" else "call", start_byte=o.start_byte, end_byte=o.end_byte),
                        extraction_method="untrusted-input source",
                    )  # fmt: skip
                    attrs: dict[str, Any] = {"kind": kind, "trust": trust, "owasp_asi": OWASP.get(kind, ["ASI01"])}
                    if kind in ("request", "tool_input"):
                        attrs["parameter"] = parameter
                    if kind == "request":
                        attrs["route"] = handlers[o.detail.rpartition(":")[0]].node_id
                    made[sid] = Node(id=sid, type=NodeType.SOURCE, name=name, evidence=oev, confidence=0.85, resolved_by=ResolvedBy.STATIC, attrs=attrs)
                    res.sources += 1
                    if producer is not None:
                        role = "input" if kind in ("request", "tool_input") else "output"
                        res.edges.append(Edge(source=producer, target=sid, type=EdgeType.PASSES_UNTRUSTED_TO, evidence=oev, confidence=0.85,
                                              resolved_by=ResolvedBy.STATIC, attrs={"role": role}))  # fmt: skip
                if (sid, sink.node_id) in seen_edges:
                    continue
                seen_edges.add((sid, sink.node_id))
                res.edges.append(Edge(source=sid, target=sink.node_id, type=EdgeType.PASSES_UNTRUSTED_TO, evidence=ev, confidence=0.8,
                                      resolved_by=ResolvedBy.STATIC, attrs={"sink_operation": sink.operation, "kind": kind, "trust": trust}))  # fmt: skip
                res.flows += 1
                res.by_kind[kind] = res.by_kind.get(kind, 0) + 1
    res.nodes = list(made.values())
    return res
