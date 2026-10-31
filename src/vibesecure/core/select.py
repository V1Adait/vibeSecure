"""Slice selection: which functions the reader should read, chosen from the repo map by general rules.

Ported from the experiment's scratch selector (rules R1 to R6), reading the stored map instead of a finished scan.
  R1 a labelled risky operation is in the function      R2 agent framework call, agent, tool
  R3 prompt building                                    R4 validate/sanitise, or code that uses a model's reply
  R5 the call tree reaches code_exec, shell, deserialize, db_write, file_write or http_request within MAX_HOPS
  R6 the map says the function returns a yes/no verdict (a guard)
Reading priority = rank*10 + 5 if untrusted data reaches the dangerous call + (3 - distance).
The untrusted flag needs flows; those are computed only inside the selected slices (core/lite.py), then `mark_untrusted` runs.
"""

import collections
from dataclasses import dataclass, field
from pathlib import Path

from vibesecure.graph.store import GraphStore
from vibesecure.l0.scope import path_scope
from vibesecure.l1.inventory import is_test_path
from vibesecure.l1.slices import RedactMap
from vibesecure.schema.graph import EdgeType, Node, NodeType

HIGH_IMPACT = {"code_exec", "shell", "deserialize", "db_write", "file_write", "http_request"}
REACH_OPS = {"shell", "code_exec", "file_read", "file_write", "http_request", "secret_read"}
MAX_HOPS, MAX_LINES, MAX_CHARS = 3, 140, 6000
SOURCE_SUFFIXES = (".py", ".js", ".ts", ".mjs")


@dataclass
class CoreSlice:
    id: str
    file: str
    name: str
    start: int
    end: int
    why: list[str]
    code: str  # numbered lines ("N: text"), secrets redacted, plus the callees on the path
    path: list[str]  # names of the functions down to the dangerous call
    path_ids: list[str]
    dist: int | None
    untrusted: bool = False
    ops: list[str] = field(default_factory=list)
    path_ops: list[str] = field(default_factory=list)
    rank: int = -1


def func_of(node_id: str) -> str:
    return node_id.split("#", 1)[0]


def reverse_distances(callers: dict[str, set[str]], sources: set[str], hops: int, via: dict[str, str] | None = None) -> dict[str, int]:
    """Shortest number of calls from each function to any of `sources`, up to `hops`; `via[f]` is f's callee on that path."""
    dist = {s: 0 for s in sources}
    frontier = set(sources)
    for d in range(1, hops + 1):
        nxt: set[str] = set()
        for fn in sorted(frontier):
            for c in sorted(callers.get(fn, ())):
                if c not in dist:
                    dist[c] = d
                    if via is not None:
                        via[c] = fn
                    nxt.add(c)
        frontier = nxt
    return dist


def code_only(code: str) -> str:
    return "\n".join(line.split(": ", 1)[1] if line.split(": ", 1)[0].isdigit() and ": " in line else line for line in code.splitlines())


class SliceSelector:
    def __init__(self, store: GraphStore, root: Path, redact: RedactMap | None = None) -> None:
        self.root, self.redact = root, redact or {}
        self.nodes: dict[str, Node] = {n.id: n for n in store.nodes()}
        self.store = store
        self.callers: dict[str, set[str]] = collections.defaultdict(set)
        self.why: dict[str, set[str]] = collections.defaultdict(set)
        self.ops: dict[str, set[str]] = collections.defaultdict(set)
        self.danger: set[str] = set()
        self.op_nodes_by_fn: dict[str, list[str]] = collections.defaultdict(list)
        self.dist: dict[str, int] = {}
        self.via: dict[str, str] = {}
        self._index()

    def _index(self) -> None:
        agent_pkgs = {
            nid.replace("pkg:", "").replace("/", ":", 1) for nid, n in self.nodes.items()
            if n.type == NodeType.PACKAGE and any(isinstance(c, dict) and c.get("tag") == "agent_framework" for c in (n.attrs.get("capabilities") or []))  # type: ignore[union-attr]
        }
        has_llm: set[str] = set()
        for nid, n in self.nodes.items():
            fn, a = func_of(nid), n.attrs
            if n.type == NodeType.LLM_CALL:
                has_llm.add(fn)
                if a.get("package") in agent_pkgs:
                    self.why[fn].add("R2")
            if n.type == NodeType.OPERATION:
                op = a.get("operation")
                if isinstance(op, str):
                    self.ops[fn].add(op)
                    self.op_nodes_by_fn[fn].append(nid)
                    if op in REACH_OPS:
                        self.why[fn].add("R1")
                    if op in HIGH_IMPACT:
                        self.danger.add(fn)
                    if op in ("validate", "sanitise"):
                        self.why[fn].add("R4")
            if n.type in (NodeType.AGENT, NodeType.CONTROL_LOOP, NodeType.TOOL):
                self.why[str(a.get("function") or fn)].add("R2")
            if n.type == NodeType.PROMPT:
                self.why[fn].add("R3")
            if n.type == NodeType.FUNCTION:
                fb = a.get("failure_behaviour")
                if isinstance(fb, dict) and fb.get("behaviour") == "returns_false":
                    ret = fb.get("returns")
                    if isinstance(ret, dict) and (ret.get("predicate") or ret.get("false")):
                        self.ops[nid].add("guard")
                        self.why[nid].add("R6")
        for e in self.store.edges(EdgeType.INVOKES):
            s, t = self.nodes.get(e.source), self.nodes.get(e.target)
            if s is None or t is None:
                continue
            if s.type in (NodeType.FUNCTION, NodeType.MODULE) and t.type == NodeType.FUNCTION:
                self.callers[t.id].add(s.id)
            if s.id in has_llm and t.id not in has_llm and t.type == NodeType.FUNCTION:
                self.why[t.id].add("R4")
        self.dist = reverse_distances(self.callers, self.danger, MAX_HOPS, self.via)
        for fn in self.dist:
            self.why[fn].add("R5")

    def _lines(self, file: str) -> list[str] | None:
        try:
            return (self.root / file).read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            return None

    def select(self) -> list[CoreSlice]:
        out: list[CoreSlice] = []
        for fn, reasons in sorted(self.why.items()):
            node = self.nodes.get(fn)
            if node is None or node.type != NodeType.FUNCTION:
                continue
            ev = node.evidence
            if path_scope(ev.file) or is_test_path(ev.file) or not ev.file.endswith(SOURCE_SUFFIXES):
                continue
            lines = self._lines(ev.file)
            if lines is None:
                continue
            flagged = self.redact.get(ev.file, set())
            a, b = ev.start_line, min(ev.end_line, ev.start_line + MAX_LINES - 1)
            text = "\n".join(f"{i}: {'<redacted>' if i in flagged else lines[i - 1]}" for i in range(a, b + 1) if i <= len(lines))[:MAX_CHARS]
            # A function that only forwards a call shows nothing dangerous: add the code of the functions down the path.
            chain: list[str] = []
            cur = fn
            while self.dist.get(cur, 0) > 0 and cur in self.via and len(chain) < MAX_HOPS:
                cur = self.via[cur]
                chain.append(cur)
            for k, callee in enumerate(chain, 1):
                cn = self.nodes.get(callee)
                clines = self._lines(cn.evidence.file) if cn is not None else None
                if cn is None or clines is None:
                    continue
                cflag = self.redact.get(cn.evidence.file, set())
                ca, cb = cn.evidence.start_line, min(cn.evidence.end_line, cn.evidence.start_line + 59)
                text += f"\n\n[[CALLEE {k} ON THE PATH: {callee.split('::', 1)[-1]} in {cn.evidence.file}]]\n" + "\n".join(
                    f"{i}: {'<redacted>' if i in cflag else clines[i - 1]}" for i in range(ca, cb + 1) if i <= len(clines))
            path_ops: set[str] = set()
            for c in chain:
                path_ops |= self.ops.get(c, set())
            out.append(CoreSlice(
                id=fn, file=ev.file, name=fn.split("::", 1)[-1], start=a, end=b, why=sorted(reasons), code=text[: MAX_CHARS * 2],
                path=[c.split("::", 1)[-1] for c in chain], path_ids=chain, dist=self.dist.get(fn),
                ops=sorted(self.ops.get(fn, set())), path_ops=sorted(path_ops),
            ))
        return out

    def flow_scope(self, slices: list[CoreSlice]) -> set[str]:
        """Functions whose risky calls need flows: the selected slices and the functions on their paths."""
        return {s.id for s in slices} | {p for s in slices for p in s.path_ids}

    def source_kinds_by_function(self) -> dict[str, set[str]]:
        """Kinds of Source node whose data reaches a risky call, keyed by the function holding that call."""
        out: dict[str, set[str]] = collections.defaultdict(set)
        for e in self.store.edges(EdgeType.PASSES_UNTRUSTED_TO):
            kind = e.attrs.get("kind")
            if "sink_operation" in e.attrs and isinstance(kind, str):
                out[func_of(e.target)].add(kind)
        return out

    def mark_untrusted(self, slices: list[CoreSlice]) -> None:
        untrusted_danger = {
            func_of(e.target) for e in self.store.edges(EdgeType.PASSES_UNTRUSTED_TO)
            if "sink_operation" in e.attrs and e.attrs.get("sink_operation") in HIGH_IMPACT
        }
        udist = reverse_distances(self.callers, untrusted_danger, MAX_HOPS)
        for s in slices:
            s.untrusted = s.id in udist


def priority(s: CoreSlice) -> int:
    d = s.dist
    return s.rank * 10 + (5 if s.untrusted else 0) + ((3 - d) if d is not None else 0)
