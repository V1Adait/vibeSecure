"""The security view: a small, clear graph of what matters for security and AI agents.

The repo map (graph.db) holds every function, module and call: tens of thousands of nodes on a
real repo. The view keeps the few that matter (routes and their guards, untrusted inputs, agents,
model calls, prompts, tools, memory, approval gates, risky operations, tables, secrets, containers,
workflows, vulnerable packages), folds the plain code between them into "reaches" edges (how many
calls, and a few of the functions on the way), and groups repeats (859 file writes through one
package become one node). Nodes on a finding's path are never grouped, so every finding can be
followed exactly. Which nodes are kept and how much detail is shown is data (security_view.yaml).

Deterministic: the same graph always gives the same view, with the repo map's own node ids for
single nodes and `group:<key>` ids for groups.
"""

import json
from collections import defaultdict, deque
from dataclasses import dataclass
from importlib import resources

import yaml
from pydantic import JsonValue

from vibesecure.graph.store import GraphStore
from vibesecure.schema.evidence import Frozen
from vibesecure.schema.finding import SEVERITY_RANK, Finding, Layer, Severity
from vibesecure.schema.graph import Edge, EdgeType, Node, NodeType

FORMAT = "vibesecure.security-view/1"
TRANSPARENT = frozenset({NodeType.FUNCTION, NodeType.CLASS, NodeType.HANDLER, NodeType.MODULE})
KIND_ORDER = ("entry", "guard", "input", "ai", "sink", "data", "secret", "infra", "dependency", "other")
DROPPED_EDGES = frozenset({EdgeType.IMPORTS, EdgeType.LOGS_TO})
GUARDED = frozenset({NodeType.ENDPOINT, NodeType.HANDLER, NodeType.FUNCTION, NodeType.TOOL, NodeType.CONTROL_LOOP})
REACH_FROM = frozenset({NodeType.ENDPOINT, NodeType.TOOL, NodeType.MIDDLEWARE})
MAX_VISIT = 4000  # nodes one fold may walk through
# When one expression makes several labelled calls (`db.from(t).select().eq()`), it is shown once,
# as its strongest operation.
OP_RANK = {
    "shell": 9, "code_exec": 9, "deserialize": 8, "db_write": 7, "file_write": 7, "vector_write": 7, "http_request": 6,
    "mcp_client": 6, "mcp_server": 6, "llm_call": 6, "agent_run": 6, "queue": 5, "secret_read": 5, "auth_check": 5,
    "db_read": 3, "vector_query": 3, "embedding": 2,
}  # fmt: skip
MAX_FINDINGS_SHOWN = 10
SAMPLE = 5
MAX_PARTS = 12


def _resolved_by(nodes: list[Node]) -> str:
    kinds = {n.resolved_by.value for n in nodes}
    return "model" if "model" in kinds else "live" if "live" in kinds else "static"


class ViewFinding(Frozen):
    id: str
    check_id: str
    severity: Severity
    title: str
    layer: str


class ViewNode(Frozen):
    id: str
    kind: str  # entry, guard, input, ai, sink, data, secret, infra, dependency
    type: str  # the repo map's node type
    label: str
    file: str = ""
    line: int = 0
    members: int = 1  # more than 1: a group of similar nodes
    sample: list[str] = []  # for a group, the first few member ids
    parts: list[str] = []  # for a group, what the first members are ("label  (file:line)"), for a reader
    confidence: float = 1.0  # the lowest of the members'
    resolved_by: str = "static"  # "model" if any member was labelled by a model, else "live" if any was, else "static"
    attrs: dict[str, JsonValue] = {}
    findings: list[ViewFinding] = []
    finding_counts: dict[str, int] = {}
    worst: Severity | None = None


class ViewEdge(Frozen):
    source: str
    target: str
    type: str  # the repo map's edge type, or "reaches" for plain code folded away
    count: int = 1  # edges of the repo map this one stands for
    hops: int = 0  # for "reaches": calls between the two
    via: list[str] = []  # for "reaches": the first functions on the way


class FindingPath(Frozen):
    finding_id: str
    check_id: str
    severity: Severity
    title: str
    nodes: list[str]  # view node ids, the finding's subject first


class SecurityView(Frozen):
    format: str = FORMAT
    graph_nodes: int
    graph_edges: int
    nodes: list[ViewNode]
    edges: list[ViewEdge]
    paths: list[FindingPath]
    notes: list[str] = []

    def node(self, node_id: str) -> ViewNode | None:
        return next((n for n in self.nodes if n.id == node_id), None)


@dataclass(frozen=True)
class TypeRule:
    kind: str
    attrs: tuple[str, ...]
    max_detail: int | None
    when: tuple[str, ...]


@dataclass(frozen=True)
class Rules:
    keep: dict[str, TypeRule]
    operations: frozenset[str]
    policies_only_when: tuple[str, ...]
    max_detail: int
    max_nodes: int
    reach_depth: int


def load_rules() -> Rules:
    data = yaml.safe_load(resources.files("vibesecure.graph").joinpath("security_view.yaml").read_text(encoding="utf-8"))
    keep = {
        name: TypeRule(str(r["kind"]), tuple(r.get("attrs", [])), r.get("max_detail"), tuple(r.get("when", [])))
        for name, r in data["keep"].items()
    }  # fmt: skip
    return Rules(keep, frozenset(data["operations"]), tuple(data.get("policies_only_when", [])), int(data["max_detail"]),
                 int(data["max_nodes"]), int(data["reach_depth"]))  # fmt: skip


def _findings(store: GraphStore) -> tuple[dict[str, Finding], dict[str, list[str]]]:
    """All findings in the store, and the finding ids attached to each node."""
    found = {f.id: f for f in (Finding.model_validate_json(str(row[0])) for row in store.query("SELECT data FROM findings"))}
    attached: dict[str, list[str]] = defaultdict(list)
    for node_id, finding_id in store.query("SELECT node_id, finding_id FROM node_findings ORDER BY node_id, finding_id"):
        if str(finding_id) in found:
            attached[str(node_id)].append(str(finding_id))
    return found, attached


def _prefix(path: str, depth: int = 2) -> str:
    """The first `depth` fixed segments of a route (`/api/users/:id` -> `/api/users`); depth 0 is every route."""
    parts = [p for p in path.split("/") if p and not p.startswith(":") and not p.startswith("{")]
    return "/" + "/".join(parts[:depth]) if parts and depth else "/"


GROUP_LABELS = {
    NodeType.CI_WORKFLOW: "CI workflows", NodeType.CONTAINER: "containers", NodeType.HARNESS_CONFIG: "agent rules and settings files",
    NodeType.MIDDLEWARE: "middleware", NodeType.DEPLOY_TARGET: "deploy targets",
}  # fmt: skip
STDLIB_NAMES = {"stdlib:node": "Node.js built-ins", "stdlib:js": "JavaScript built-ins", "stdlib:python": "the Python standard library",
                "stdlib:builtins": "Python built-ins"}  # fmt: skip
# How each kind of untrusted input is named.
INPUT_NAMES = {"request": "request input", "tool_input": "tool input (chosen by the model)", "model_output": "model output",
               "stored_data": "stored data", "queue_message": "queue message", "browser_client": "browser write"}  # fmt: skip


def _input_name(kind: object) -> str:
    return INPUT_NAMES.get(str(kind), str(kind or "untrusted").replace("_", " "))


def _short(package: object) -> str:
    text = str(package or "unknown")
    if text in STDLIB_NAMES:
        return STDLIB_NAMES[text]
    if text.startswith("unknown:"):
        return f"code in {text.split(':', 1)[1]} (no library known)"
    return text.split(":", 1)[-1] if text.startswith(("npm:", "pypi:", "stdlib:")) else text


class _Builder:
    def __init__(self, store: GraphStore, rules: Rules) -> None:
        self.rules = rules
        self.nodes = {n.id: n for n in store.nodes()}
        self.edges = list(store.edges())
        self.findings, self.attached = _findings(store)
        self.l2 = sorted((f for f in self.findings.values() if f.layer == Layer.L2), key=lambda f: (-SEVERITY_RANK[f.severity], f.id))
        self.pinned = {i for f in self.l2 for i in f.node_ids}
        self.out: dict[str, list[Edge]] = defaultdict(list)
        for e in self.edges:
            self.out[e.source].append(e)
        # A handler (or a function serving a route) is shown as its route.
        self.serves: dict[str, list[str]] = defaultdict(list)
        for e in self.edges:
            src = self.nodes.get(e.source)
            if e.type == EdgeType.INVOKES and src is not None and src.type == NodeType.ENDPOINT:
                self.serves[e.target].append(e.source)
        self.kind = self._select()
        self.alias = self._merge_chains()
        for inner in self.alias:
            del self.kind[inner]

    # ------------------------------------------------------------------ selection

    def _select(self) -> dict[str, str]:
        guards = set()
        for e in self.edges:
            src, dst = self.nodes.get(e.source), self.nodes.get(e.target)
            if e.type == EdgeType.GUARDED_BY and src is not None and dst is not None and src.type in GUARDED and dst.type in (*TRANSPARENT, NodeType.PACKAGE):
                guards.add(dst.id)
        kind: dict[str, str] = {}
        for n in self.nodes.values():
            k = self._kind_of(n, guards)
            if k is not None:
                kind[n.id] = k
        return kind

    def _kind_of(self, n: Node, guards: set[str]) -> str | None:
        pinned = n.id in self.pinned
        if n.id in guards and n.type != NodeType.MIDDLEWARE:
            return "guard"
        rule = self.rules.keep.get(n.type.value)
        if rule is not None:
            op = n.attrs.get("operation")
            if isinstance(op, str) and op not in self.rules.operations and not pinned:
                return None
            if rule.when and not pinned and not self.attached.get(n.id) and not any(n.attrs.get(w) for w in rule.when):
                return None
            if n.type == NodeType.POLICY and not pinned and not any(n.attrs.get(w) for w in self.rules.policies_only_when):
                return None
            return rule.kind
        if n.type == NodeType.PACKAGE and self.attached.get(n.id):
            return "dependency"
        if pinned and n.type not in TRANSPARENT:
            return "other"
        return None

    def _merge_chains(self) -> dict[str, str]:
        """inner call site -> the call site that stands for it. Two cases are shown once: the calls of
        one chained expression (`db.from(t).select().eq()`: they start at the same byte), and the same
        call made more than once in one function. The strongest operation represents them, a node on
        a finding's path first."""
        by_chain: dict[tuple[str, int], list[Node]] = defaultdict(list)
        by_call: dict[tuple[str, str, str], list[Node]] = defaultdict(list)
        for node_id in self.kind:
            n = self.nodes[node_id]
            op = n.attrs.get("operation")
            if not isinstance(op, str):
                continue
            span = n.evidence.span
            if span is not None and span.start_byte is not None:
                by_chain[(n.evidence.file, span.start_byte)].append(n)
            by_call[(n.id.split("#", 1)[0], op, str(n.attrs.get("symbol")))].append(n)
        alias: dict[str, str] = {}
        for members in [*by_chain.values(), *by_call.values()]:
            if len(members) < 2:
                continue
            best = max(members, key=lambda n: (n.id in self.pinned, OP_RANK.get(str(n.attrs.get("operation")), 0),
                                               n.evidence.span.end_byte if n.evidence.span and n.evidence.span.end_byte else 0, n.id))  # fmt: skip
            for n in members:
                if n.id != best.id and n.id not in self.pinned:
                    alias.setdefault(n.id, best.id)
        return {inner: self._final(outer, alias) for inner, outer in alias.items()}

    @staticmethod
    def _final(node_id: str, alias: dict[str, str]) -> str:
        seen = set()
        while node_id in alias and node_id not in seen:
            seen.add(node_id)
            node_id = alias[node_id]
        return node_id

    # ------------------------------------------------------------------ edges

    def _fold(self, node_id: str) -> list[str]:
        """The kept nodes a repo-map node is shown as: itself, or the routes it serves."""
        if node_id in self.kind:
            return [node_id]
        if node_id in self.alias:
            return [self.alias[node_id]]
        return [e for e in self.serves.get(node_id, ()) if e in self.kind]

    def _reaches(self, start: Node) -> dict[str, tuple[int, tuple[str, ...]]]:
        """Kept nodes reached from `start` through plain code: target -> (calls, functions on the way)."""
        if start.type in REACH_FROM:
            roots = [e.target for e in self.out.get(start.id, ()) if e.type == EdgeType.INVOKES and e.target not in self.kind]
        else:
            roots = [start.id]  # a guard function: its own code
        found: dict[str, tuple[int, tuple[str, ...]]] = {}
        seen = set(roots)
        queue: deque[tuple[str, int, tuple[str, ...]]] = deque((r, 1, (r,)) for r in roots)
        while queue and len(seen) < MAX_VISIT:
            node, depth, path = queue.popleft()
            for e in self.out.get(node, ()):
                t = e.target
                if e.type != EdgeType.INVOKES or t in seen:
                    continue
                seen.add(t)
                t = self.alias.get(t, t)
                if t in self.kind and t != start.id:
                    found.setdefault(t, (depth, path))
                    continue
                tn = self.nodes.get(t)
                if tn is not None and tn.type in TRANSPARENT and depth < self.rules.reach_depth:
                    queue.append((t, depth + 1, (*path, t)))
        return found

    def raw_edges(self) -> list[tuple[str, str, str, int, tuple[str, ...]]]:
        """(source, target, type, hops, via) between kept nodes, before grouping."""
        out: list[tuple[str, str, str, int, tuple[str, ...]]] = []
        for e in self.edges:
            if e.type in DROPPED_EDGES or (e.type == EdgeType.INVOKES and e.source not in self.kind):
                continue  # calls out of plain code are covered by the folded "reaches" edges
            for s in self._fold(e.source):
                for t in self._fold(e.target):
                    if s != t:
                        out.append((s, t, e.type.value, 0, ()))
        for node_id, k in self.kind.items():
            n = self.nodes[node_id]
            if n.type in REACH_FROM or k == "guard":
                for t, (hops, path) in self._reaches(n).items():
                    out.append((node_id, t, "reaches", hops, path))
        return out

    # ------------------------------------------------------------------ grouping

    def _group_key(self, n: Node, depth: int = 2) -> tuple[str, str]:
        a = n.attrs
        op = a.get("operation")
        if isinstance(op, str):
            return f"op:{op}:{a.get('package')}", f"{op} via {_short(a.get('package'))}"
        if n.type == NodeType.ENDPOINT:
            prefix = _prefix(str(a.get("full_path") or a.get("path") or ""), depth)
            return f"routes:{prefix}", ("all routes" if prefix == "/" else f"routes under {prefix}")
        if n.type == NodeType.SOURCE:
            return f"source:{a.get('kind')}:{a.get('trust')}", f"{_input_name(a.get('kind'))} ({a.get('trust')})"
        if n.type == NodeType.TABLE:
            rls = "with" if a.get("rls_enabled") else "without"
            schema = a.get("schema") or n.name.split(".")[0]
            return f"tables:{schema}:{rls}", f"tables in {schema} {rls} row-level security"
        if n.type == NodeType.CREDENTIAL:
            return f"credentials:{a.get('kind')}", f"secret-like {str(a.get('kind') or 'credential').replace('_', ' ')}s"
        if n.type in GROUP_LABELS:
            return f"type:{n.type.value}", GROUP_LABELS[n.type]
        if n.type == NodeType.TOOL:
            return f"tools:{a.get('registered_by') or n.evidence.file}", f"tools registered by {a.get('registered_by') or n.evidence.file}"
        if n.type == NodeType.PROMPT:
            return f"prompts:{n.evidence.file}", f"prompts in {n.evidence.file}"
        if self.kind.get(n.id) == "guard":
            return "guards", "middleware and dependencies"
        if n.type == NodeType.PACKAGE:
            return "packages:vulnerable", "dependencies with known vulnerabilities"
        return f"type:{n.type.value}", f"{n.type.value} nodes"

    def groups(self, override: int | None, linked: set[str], depth: int = 2) -> dict[str, tuple[str, str]]:
        """node id -> (group id, group label) for the nodes shown as part of a group. A risky call that
        nothing in the view reaches (no route, tool, guard or untrusted input) is not part of any
        story: such calls are summarised per operation."""
        members: dict[tuple[str, str], list[str]] = defaultdict(list)
        limits: dict[tuple[str, str], int] = {}
        for node_id in sorted(self.kind):
            if node_id in self.pinned:
                continue
            n = self.nodes[node_id]
            op = n.attrs.get("operation")
            if isinstance(op, str) and self.kind[node_id] == "sink" and node_id not in linked and not self.attached.get(node_id):
                key = (f"elsewhere:{op}", f"{op} elsewhere, not reached from a route, tool or untrusted input")
                members[key].append(node_id)
                limits[key] = 1
                continue
            key = self._group_key(n, depth)
            members[key].append(node_id)
            rule = self.rules.keep.get(n.type.value)
            limit = rule.max_detail if rule is not None and rule.max_detail is not None else self.rules.max_detail
            limits[key] = limit if override is None else min(limit, override)
        out: dict[str, tuple[str, str]] = {}
        for key, ids in members.items():
            if len(ids) > limits[key]:
                for node_id in ids:
                    out[node_id] = (f"group:{key[0]}", key[1])
        return out

    # ------------------------------------------------------------------ assembly

    def _label(self, n: Node) -> str:
        """A label that says what the node is. For a call site: the operation, the call and the
        function making it (`db_read: from.select (NotesPage)`)."""
        op = n.attrs.get("operation")
        if not isinstance(op, str):
            a, t = n.attrs, n.type
            if self.kind.get(n.id) == "guard":
                return f"guard: {n.name}"
            prefix = {
                NodeType.MIDDLEWARE: "middleware", NodeType.PROMPT: "prompt", NodeType.TOOL: "tool", NodeType.MEMORY: "memory",
                NodeType.MCP_SERVER: "MCP server", NodeType.CONTAINER: "container", NodeType.CI_WORKFLOW: "workflow",
                NodeType.DEPLOY_TARGET: "deploys to", NodeType.PACKAGE: "dependency", NodeType.APPROVAL_GATE: "approval",
            }.get(t)  # fmt: skip
            if t == NodeType.SOURCE:
                name = _input_name(a.get("kind"))
                return n.name if n.name.startswith(name) else f"{name}: {n.name}"
            if t == NodeType.TABLE:
                return f"{a.get('kind') or 'table'} {n.name}"
            if t == NodeType.POLICY:
                return f"policy {n.name} on {a.get('table') or n.id.split('/')[0].removeprefix('policy:')}"
            if t == NodeType.HARNESS_CONFIG:
                return f"{str(a.get('kind') or 'agent config').replace('_', ' ')}: {n.name}"
            if prefix == "deploys to":
                return f"deploys to {n.name}"
            if prefix and n.name == prefix:
                return f"{prefix} ({n.evidence.file})"
            return f"{prefix}: {n.name}" if prefix else n.name
        caller = n.id.split("#", 1)[0].rsplit("::", 1)[-1]
        if caller == "<module>":
            caller = n.evidence.file.rsplit("/", 1)[-1]
        return f"{op}: {n.name} ({caller})"

    def _attrs(self, n: Node) -> dict[str, JsonValue]:
        rule = self.rules.keep.get(n.type.value)
        names = rule.attrs if rule is not None else ()
        out: dict[str, JsonValue] = {k: n.attrs[k] for k in names if k in n.attrs and n.attrs[k] not in (None, "", [], {})}
        if n.type == NodeType.TABLE:
            out["policy_count"] = n.attrs.get("policy_count", 0)
        return out

    def _finding_list(self, ids: list[str]) -> tuple[list[ViewFinding], dict[str, int], Severity | None]:
        unique = sorted({i for i in ids if i in self.findings}, key=lambda i: (-SEVERITY_RANK[self.findings[i].severity], i))
        counts: dict[str, int] = defaultdict(int)
        for i in unique:
            counts[self.findings[i].severity.value] += 1
        shown = [ViewFinding(id=i, check_id=self.findings[i].check_id, severity=self.findings[i].severity, title=self.findings[i].title,
                             layer=self.findings[i].layer.value) for i in unique[:MAX_FINDINGS_SHOWN]]  # fmt: skip
        worst = self.findings[unique[0]].severity if unique else None
        return shown, dict(counts), worst

    def assemble(self, override: int | None, raw: list[tuple[str, str, str, int, tuple[str, ...]]], depth: int = 2) -> SecurityView:
        linked = {x for s, t, *_ in raw for x in (s, t)}
        grouped = self.groups(override, linked, depth)
        view_id = lambda i: grouped[i][0] if i in grouped else i  # noqa: E731
        members: dict[str, list[str]] = defaultdict(list)
        for node_id in self.kind:
            members[view_id(node_id)].append(node_id)
        merged_into: dict[str, list[str]] = defaultdict(list)  # findings of a chain's inner calls go to its node
        for inner, outer in self.alias.items():
            merged_into[outer].append(inner)
        l2_by_subject: dict[str, list[str]] = defaultdict(list)
        for f in self.l2:
            l2_by_subject[f.node_ids[0]].append(f.id)
        nodes: list[ViewNode] = []
        for vid, ids in members.items():
            ids.sort()
            finding_ids = [f for i in ids for j in (i, *merged_into.get(i, ())) for f in (*self.attached.get(j, ()), *l2_by_subject.get(j, ()))]
            shown, counts, worst = self._finding_list(finding_ids)
            first = self.nodes[ids[0]]
            if vid.startswith("group:"):
                label = grouped[ids[0]][1]
                common: dict[str, JsonValue] = {}
                rule = self.rules.keep.get(first.type.value)
                for name in rule.attrs if rule is not None else ():
                    values = {json.dumps(self.nodes[i].attrs.get(name), sort_keys=True) for i in ids}
                    if len(values) == 1 and self.nodes[ids[0]].attrs.get(name) not in (None, "", [], {}):
                        common[name] = self.nodes[ids[0]].attrs[name]
                common["files"] = len({self.nodes[i].evidence.file for i in ids})
                nodes.append(ViewNode(id=vid, kind=self.kind[ids[0]], type=first.type.value, label=f"{label} ({len(ids)})", members=len(ids),
                                      sample=ids[:SAMPLE], parts=[f"{self._label(self.nodes[i])}  ({self.nodes[i].evidence.file}:{self.nodes[i].evidence.start_line})" for i in ids[:MAX_PARTS]],
                                      confidence=min(self.nodes[i].confidence for i in ids), resolved_by=_resolved_by([self.nodes[i] for i in ids]),
                                      attrs=common, findings=shown, finding_counts=counts, worst=worst))  # fmt: skip
            else:
                nodes.append(ViewNode(id=vid, kind=self.kind[vid], type=first.type.value, label=self._label(first), file=first.evidence.file,
                                      line=first.evidence.start_line, confidence=first.confidence, resolved_by=first.resolved_by.value,
                                      attrs=self._attrs(first), findings=shown, finding_counts=counts, worst=worst))  # fmt: skip
        # The same label twice (functions of one name in different files): say where each is.
        label_uses: dict[str, int] = defaultdict(int)
        for n in nodes:
            label_uses[n.label] += 1
        nodes = [n.model_copy(update={"label": f"{n.label} in {n.file}"}) if label_uses[n.label] > 1 and n.file else n for n in nodes]
        nodes.sort(key=lambda n: (KIND_ORDER.index(n.kind) if n.kind in KIND_ORDER else len(KIND_ORDER),
                                  -(SEVERITY_RANK[n.worst] if n.worst else -1), n.label, n.id))  # fmt: skip
        merged: dict[tuple[str, str, str], list[tuple[int, tuple[str, ...]]]] = defaultdict(list)
        for s, t, typ, hops, via in raw:
            vs, vt = view_id(s), view_id(t)
            if vs != vt:
                merged[(vs, vt, typ)].append((hops, via))
        edges = []
        for (s, t, typ), uses in sorted(merged.items()):
            hops, via = min(uses, key=lambda u: (u[0], u[1]))
            names = [self.nodes[i].name if i in self.nodes else i for i in via[:3]]
            edges.append(ViewEdge(source=s, target=t, type=typ, count=len(uses), hops=hops, via=names))
        paths = []
        for f in self.l2:
            seen: list[str] = []
            for i in f.node_ids:
                for v in self._fold(i) if i not in self.kind else [i]:
                    if view_id(v) not in seen:
                        seen.append(view_id(v))
            paths.append(FindingPath(finding_id=f.id, check_id=f.check_id, severity=f.severity, title=f.title, nodes=seen))
        hidden = sum(1 for node_id, ids in self.attached.items() if node_id not in self.kind for _ in ids)
        notes = [f"{len(self.nodes):,} nodes and {len(self.edges):,} edges in graph.db; this view shows {len(nodes)} nodes and {len(edges)} edges. "
                 "Plain functions, modules and low-risk calls are folded into 'reaches' edges or left out; similar nodes are grouped."]  # fmt: skip
        if hidden:
            notes.append(f"{hidden} finding(s) are on code (functions, files) outside the view; they are in report.json.")
        return SecurityView(graph_nodes=len(self.nodes), graph_edges=len(self.edges), nodes=nodes, edges=edges, paths=paths, notes=notes)


def build_security_view(store: GraphStore, rules: Rules | None = None) -> SecurityView:
    """The security view of the graph in `store`, grouped more eagerly until it fits `max_nodes`."""
    rules = rules or load_rules()
    b = _Builder(store, rules)
    raw = b.raw_edges()
    view = b.assemble(None, raw)
    # Too many nodes: group more eagerly, then group routes under shorter prefixes, up to all routes in one.
    for override, depth in ((2, 2), (1, 2), (0, 2), (0, 1), (0, 0)):
        if len(view.nodes) <= rules.max_nodes:
            break
        view = b.assemble(override, raw, depth)
    if len(view.nodes) > rules.max_nodes:
        view = view.model_copy(update={"notes": [*view.notes, f"The view has {len(view.nodes)} nodes, more than the {rules.max_nodes} intended: "
                                                             "that many nodes are on the paths of findings, which are never grouped."]})  # fmt: skip
    return view


__all__ = ["FORMAT", "FindingPath", "SecurityView", "ViewEdge", "ViewFinding", "ViewNode", "build_security_view", "load_rules"]
