"""Untrusted data and where it goes: Source nodes and `passes_untrusted_to` edges.

A source is data an attacker, a model or the outside world controls:
- request input: the parameters of a route handler (minus the response and `next`, and anything the
  framework injects as a dependency); trust `attacker`, narrowed by the route's guards in L2
- tool input: the parameters of a tool function, chosen by the model; trust `model`
- callback input: the parameters of a function handed to a call labelled as consuming messages or
  registering a route (a queue consumer, a webhook), when nothing in the repo calls it
- model output, web content, retrieved documents, MCP responses, file contents: the results of
  labelled calls; trust `model` or `external`
- stored data: a read of a store (table, collection, file) that the code also writes with data from
  one of the sources above. It inherits the worst trust of its writers; the match is by store name,
  so confidence is lower
- browser client writes: a database write made from code that runs in the browser, which anyone can
  trigger, restricted only by the database's own rules

A sink is a labelled operation that does damage with data it is given (a database or file write,
a shell or code run, an outbound request, a model call, ...). For each sink the arguments that
carry data are traced backwards with the content tracer; each source reached gets an edge to the
sink. Stored data is found by rounds: sources reach writes, writes taint stores, reads of tainted
stores are new sources, until nothing new appears.

What cannot be placed is listed, not skipped: parameters of uncalled functions that reach a sink
but are no known entry point, traces cut by a limit, and tainted writes whose store has no name.
Nothing here models validation or sanitising: the path is recorded and the L2 check judges it.
"""

from dataclasses import dataclass, field
from importlib import resources
from typing import Any

import yaml
from pydantic import JsonValue

from vibesecure.l1.endpoints import EndpointDef
from vibesecure.l1.gaps import STORE_UNNAMED, TRACE_CUT, UNKNOWN_ENTRY, Gap
from vibesecure.l1.harness.content import ContentTracer, Origin, path_attrs, sink_hop
from vibesecure.l1.harness.segments import segment_of
from vibesecure.l1.harness.guards import _function_node, _handed, _identifiers
from vibesecure.l1.harness.prompts import _store_names
from vibesecure.l1.resolve.callgraph import CodeGraph, ExternalCall
from vibesecure.l1.resolve.structure import CallSite
from vibesecure.schema.evidence import Evidence, ResolvedBy, SyntaxSpan
from vibesecure.schema.graph import Edge, EdgeType, Node, NodeType

OWASP = {"tool_input": ["ASI02"], "model_output": ["ASI01", "ASI02"], "stored_data": ["ASI01", "ASI06"]}
PROMPT_KEYS = ("system", "messages", "prompt", "input", "contents", "content", "query", "text")
TRUST_RANK = {"attacker": 3, "external": 2, "model": 1}
STORE_WRITES = frozenset({"db_write", "vector_write", "file_write"})
MAX_ROUNDS = 3
STORED_CONFIDENCE = 0.6  # matched by store name only


@dataclass
class FlowResult:
    nodes: list[Node] = field(default_factory=list)
    edges: list[Edge] = field(default_factory=list)
    sources: int = 0
    flows: int = 0
    by_kind: dict[str, int] = field(default_factory=dict)  # source kind -> flows
    gaps: list[Gap] = field(default_factory=list)


@dataclass(frozen=True)
class Sink:
    node_id: str
    operation: str
    call: ExternalCall
    data_arguments: tuple[str, ...]


@dataclass(frozen=True)
class Callback:
    """A function handed to a call that makes it an entry point (a queue consumer, a webhook)."""

    registered_by: str  # the registering call's node id (for a model-proven entry: the function itself)
    kind: str
    trust: str
    model: bool = False  # proven by the model from a quote in the repo, not by a labelled call
    confidence: float = 0.85


def config() -> dict[str, Any]:
    data = yaml.safe_load(resources.files("vibesecure.l1.conventions").joinpath("sources.yaml").read_text(encoding="utf-8"))
    return data if isinstance(data, dict) else {}


def _site(cg: CodeGraph, ext: ExternalCall) -> CallSite | None:
    return cg.site_index.get((ext.file, ext.end_byte))


def _sink_spans(cg: CodeGraph, sink: Sink) -> list[tuple[int, int, str | None, int | None]]:
    """Spans of the arguments that carry data into a sink. A model call: its labelled data
    arguments, else its prompt keys (the model, tools and settings are not data). Anything else
    (a database or file write, a command, a request): every argument, because the label names the
    SQL text or the path while the values are in the other arguments. Each span comes with the
    argument's keyword and its position among the positional arguments, so an edge can say which
    argument the data came through (a bound SQL parameter is not the SQL text)."""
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
    positions = {id(a): i for i, a in enumerate(x for x in site.arguments if x.keyword is None)}
    return [(a.value.start_byte, a.value.end_byte, a.keyword, positions.get(id(a))) for a in picked if a.value.type != "definition"]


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
    reads: list[Sink],  # labelled reads of stores (database, vector store), for stored data
    op_nodes: dict[tuple[str, int], str],  # (file, call end byte) -> operation node id
    endpoints: list[EndpointDef],
    tool_functions: dict[str, str],  # tool function id -> tool node id
    callbacks: dict[str, Callback],  # function id -> how it is registered as an entry point
    browser_files: frozenset[str],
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
    stored: dict[str, str] = {}  # read node id -> source node id
    unknown_entries: dict[str, set[str]] = {}  # uncalled function -> sinks its parameters reach

    def kind_of(o: Origin) -> tuple[str, str, str, str | None] | None:
        """(node id, kind, trust, producer node id) for an origin that is a source, else None."""
        if o.kind == "parameter":
            func, _, name = o.detail.rpartition(":")
            if name in skipped or name in dependencies.get(func, ()):
                return None
            if func in handlers:
                return f"{func}#source:{name}", "request", "attacker", func
            if func in tool_functions:
                return f"{func}#source:{name}", "tool_input", "model", tool_functions[func]
            if func in callbacks:
                cb = callbacks[func]
                return f"{func}#source:{name}", cb.kind, cb.trust, cb.registered_by
            return None
        if o.kind == "operation":
            node_id = op_nodes.get((o.file, o.end_byte))
            if node_id is None:
                return None
            if node_id in stored:
                sid = stored[node_id]
                return sid, "stored_data", str(made[sid].attrs["trust"]), None
            spec = source_ops.get(o.detail.split("|")[0])
            if spec is not None:
                return f"{node_id}#source", spec["kind"], spec["trust"], node_id
        return None

    def evidence(o: Origin) -> Evidence:
        return Evidence(
            file=o.file, start_line=o.start_line, end_line=o.start_line,
            span=SyntaxSpan(node_type="parameter" if o.kind == "parameter" else "call", start_byte=o.start_byte, end_byte=o.end_byte),
            extraction_method="untrusted-input source",
        )  # fmt: skip

    def call_evidence(sink: Sink) -> Evidence:
        c = sink.call
        return Evidence(
            file=c.file, start_line=c.start_line, end_line=max(c.start_line, c.end_line),
            span=SyntaxSpan(node_type="call", start_byte=c.start_byte, end_byte=c.end_byte),
            extraction_method="untrusted data traced to a labelled call",
        )  # fmt: skip

    edge_at: dict[tuple[str, str], int] = {}  # a flow edge's position in res.edges, to swap in a shorter path

    keyword_of: dict[tuple[str, str, int, int, str, str], tuple[str | None, int | None]] = {}  # (sink, origin identity) -> the argument of the shortest route (keyword, position)
    args_reached: dict[tuple[str, str, int, int, str, str], set[tuple[str | None, int | None]]] = {}  # ... and every argument it reached, by any route

    def connect(sid: str, kind: str, trust: str, sink: Sink, origin: Origin | None = None) -> None:
        """One edge per source and sink; its `path` is every step the data took, the shortest found.
        An edge into a model call also says which segment of the call the data lands in."""
        attrs: dict[str, JsonValue] = {"sink_operation": sink.operation, "kind": kind, "trust": trust}
        if origin is not None:
            attrs.update(path_attrs(origin, sink_hop(sink.call, sink.operation)))
            landed = (sink.node_id, origin.file, origin.start_byte, origin.end_byte, origin.kind, origin.detail)
            keyword, position = keyword_of.get(landed, (None, None))
            # Every argument the value reached, not only the shortest route's: `execute(f"..{x}", x)` reaches the
            # SQL text and a bound parameter, and only the first is dangerous.
            attrs["arguments_reached"] = [{"keyword": k, "position": p} for k, p in sorted(args_reached.get(landed, {(keyword, position)}), key=lambda a: (str(a[0]), a[1] if a[1] is not None else -1))]
            if sink.operation in ("llm_call", "agent_run"):
                attrs["segment"], attrs["segment_basis"] = segment_of(origin.role, keyword)
        key = (sid, sink.node_id)
        if key in seen_edges:
            i = edge_at.get(key)
            old = res.edges[i].attrs.get("path_len") if i is not None else None
            if i is not None and isinstance(old, int) and isinstance(attrs.get("path_len"), int) and attrs["path_len"] < old:  # type: ignore[operator]
                res.edges[i] = res.edges[i].model_copy(update={"attrs": attrs})
            return
        seen_edges.add(key)
        edge_at[key] = len(res.edges)
        res.edges.append(Edge(source=sid, target=sink.node_id, type=EdgeType.PASSES_UNTRUSTED_TO, evidence=call_evidence(sink), confidence=0.8,
                              resolved_by=ResolvedBy.STATIC, attrs=attrs))  # fmt: skip
        res.flows += 1
        res.by_kind[kind] = res.by_kind.get(kind, 0) + 1

    # Browser-side database writes: anyone can trigger them; only the database's own rules limit them.
    browser_writes: set[str] = set()
    for sink in sinks:
        if sink.operation == "db_write" and sink.call.file in browser_files:
            sid = f"{sink.node_id}#source:browser"
            made[sid] = Node(id=sid, type=NodeType.SOURCE, name=f"browser write {sink.node_id.rsplit('#', 1)[-1]}", evidence=call_evidence(sink),
                             confidence=0.8, resolved_by=ResolvedBy.STATIC,
                             attrs={"kind": "browser_client", "trust": "attacker", "owasp_asi": ["ASI01"], "side": "browser"})  # fmt: skip
            res.sources += 1
            browser_writes.add(sink.node_id)
            connect(sid, "browser_client", "attacker", sink)

    # Trace every sink once; what was found is classified again as stored data is discovered.
    traced: dict[str, list[Origin]] = {}
    for sink in sorted(sinks, key=lambda s: s.node_id):
        origins: dict[tuple[str, int, int, str, str], Origin] = {}
        cut = False
        for start, end, keyword, position in _sink_spans(cg, sink):
            for o in tracer.trace(sink.call.file, sink.call.caller, start, end):
                key = (o.file, o.start_byte, o.end_byte, o.kind, o.detail)
                args_reached.setdefault((sink.node_id, *key), set()).add((keyword, position))
                if key not in origins or len(o.via) < len(origins[key].via):
                    origins[key] = o  # the shorter route to the same origin
                    keyword_of[(sink.node_id, *key)] = (keyword, position)
            cut = cut or tracer.last_cuts > 0
        traced[sink.node_id] = sorted(origins.values(), key=lambda o: (o.file, o.start_byte, o.detail))
        if cut:
            res.gaps.append(Gap(f"untrusted flow: {sink.node_id}: data flowing into it was traced only part of the way (a limit or a cycle)", TRACE_CUT, sink.node_id, sink.call.file, sink.call.start_line))

    for _ in range(MAX_ROUNDS):
        tainted: dict[tuple[str, str], tuple[set[str], set[str]]] = {}  # store -> (writer sinks, trusts)
        for sink in sorted(sinks, key=lambda s: s.node_id):
            reached: set[str] = {"attacker"} if sink.node_id in browser_writes else set()  # trusts of the sources reaching this sink
            for o in traced[sink.node_id]:
                found = kind_of(o)
                if found is None:
                    func, _, name = o.detail.rpartition(":")
                    if o.kind == "parameter" and func in cg.definitions and name not in skipped and func not in handlers and func not in tool_functions:
                        unknown_entries.setdefault(func, set()).add(sink.node_id)
                    continue
                sid, kind, trust, producer = found
                if producer == sink.node_id:
                    continue  # a call result is not its own input
                if sid not in made:
                    parameter = o.detail.rpartition(":")[2]
                    label = sid.rsplit("#source", 1)[0].rsplit("::", 1)[-1]
                    attrs: dict[str, Any] = {"kind": kind, "trust": trust, "owasp_asi": OWASP.get(kind, ["ASI01"])}
                    if o.kind == "parameter":
                        attrs["parameter"] = parameter
                    if kind == "request" and o.detail.rpartition(":")[0] in handlers:  # a request entry proven by a model has no route
                        attrs["route"] = handlers[o.detail.rpartition(":")[0]].node_id
                    cb = callbacks.get(o.detail.rpartition(":")[0]) if o.kind == "parameter" else None
                    by_model = cb is not None and cb.model
                    made[sid] = Node(id=sid, type=NodeType.SOURCE, name=f"{label} {parameter}" if o.kind == "parameter" else label, evidence=evidence(o),
                                     confidence=cb.confidence if cb is not None else 0.85, resolved_by=ResolvedBy.MODEL if by_model else ResolvedBy.STATIC, attrs=attrs)  # fmt: skip
                    res.sources += 1
                    if producer is not None:
                        res.edges.append(Edge(source=producer, target=sid, type=EdgeType.PASSES_UNTRUSTED_TO, evidence=evidence(o), confidence=0.85,
                                              resolved_by=ResolvedBy.STATIC, attrs={"role": "input" if o.kind == "parameter" else "output"}))  # fmt: skip
                connect(sid, kind, trust, sink, o)
                reached.add(trust)
            if reached and sink.operation in STORE_WRITES:
                names = _store_names(tracer, cg, sink.call, sink.operation)
                if not names:
                    gap = Gap(f"untrusted flow: {sink.node_id}: untrusted data is written to a store whose name could not be determined; reads of it cannot be linked", STORE_UNNAMED, sink.node_id, sink.call.file, sink.call.start_line)
                    if gap not in res.gaps:
                        res.gaps.append(gap)
                for name in names:
                    writers, trusts = tainted.setdefault((sink.call.package or "", name), (set(), set()))
                    writers.add(sink.node_id)
                    trusts |= reached
        # Reads of a tainted store are sources in the next round.
        grew = False
        for read in sorted(reads, key=lambda s: s.node_id):
            if read.node_id in stored:
                continue
            keys = [(read.call.package or "", n) for n in sorted(_store_names(tracer, cg, read.call, read.operation))]
            hits = [k for k in keys if k in tainted]
            if not hits:
                continue
            writers = {w for k in hits for w in tainted[k][0]}
            trust = max((t for k in hits for t in tainted[k][1]), key=lambda t: TRUST_RANK.get(t, 0))
            sid, store = f"{read.node_id}#source", hits[0][1]
            ev = call_evidence(read)
            stored_attrs: dict[str, JsonValue] = {"kind": "stored_data", "trust": trust, "owasp_asi": list(OWASP["stored_data"]), "store": store, "written_by": list(sorted(writers)[:20])}
            made[sid] = Node(id=sid, type=NodeType.SOURCE, name=f"stored data {store}", evidence=ev, confidence=STORED_CONFIDENCE,
                             resolved_by=ResolvedBy.STATIC,
                             attrs=stored_attrs)
            res.sources += 1
            stored[read.node_id] = sid
            res.edges.append(Edge(source=read.node_id, target=sid, type=EdgeType.PASSES_UNTRUSTED_TO, evidence=ev, confidence=STORED_CONFIDENCE,
                                  resolved_by=ResolvedBy.STATIC, attrs={"role": "output"}))  # fmt: skip
            for w in sorted(writers):
                res.edges.append(Edge(source=w, target=sid, type=EdgeType.PASSES_UNTRUSTED_TO, evidence=ev, confidence=STORED_CONFIDENCE,
                                      resolved_by=ResolvedBy.STATIC, attrs={"role": "stored", "store": store}))  # fmt: skip
            grew = True
        if not grew:
            break

    for func, reached_sinks in sorted(unknown_entries.items()):
        d = cg.definitions[func]
        res.gaps.append(Gap(f"untrusted flow: {func} ({d.file}:{d.start_line}): its parameters reach {len(reached_sinks)} risky call(s) but nothing in the repo calls it and it is no known entry point", UNKNOWN_ENTRY, func, d.file, d.start_line, ",".join(sorted(reached_sinks))))
    # A stored-data source that reaches no sink is noise (a page that only displays the rows): drop it.
    used = {e.source for e in res.edges if "sink_operation" in e.attrs}
    dropped = {sid for sid, n in made.items() if n.attrs.get("kind") == "stored_data" and sid not in used}
    res.edges = [e for e in res.edges if e.target not in dropped and e.source not in dropped]
    res.sources -= len(dropped)
    res.nodes = [n for sid, n in made.items() if sid not in dropped]
    return res
