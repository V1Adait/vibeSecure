"""The atom graph: the security view told to a person, as atoms in molecules.

An atom is one thing a reader should know about (an input, a route, a model, a tool, a table...);
a molecule is a group of atoms that belong together (inputs, entry points and guards, agents and
models, tools and actions, memory and data, secrets, infrastructure, dependencies). Each atom has a
card: what it is, what it connects to, how it is protected, what could go wrong, where it is in the
code, and how the scan found it. Atoms are bonded where the repo map links them; a bond is thicker
the more links it stands for and dashed when it runs through plain code.

Built from the security view only (never from the scanned code), so it is deterministic and every
claim traces to a view node. Prompts are not atoms of their own when a model call or agent uses
them: they are listed on that atom's card. The card text is fixed (atoms.yaml), not model-written.
"""

from collections import defaultdict
from importlib import resources
from typing import Literal

import yaml
from pydantic import JsonValue

from vibesecure.graph.view import FindingPath, SecurityView, ViewFinding, ViewNode
from vibesecure.schema.evidence import Frozen
from vibesecure.schema.finding import SEVERITY_RANK, Severity

FORMAT = "vibesecure.atom-graph/1"
MAX_LINKS = 40  # links listed on one card; the rest are counted
MAX_PROMPT_DIR = 2  # unparented prompts are grouped by this many leading folders
MODEL_USERS = ("LLMCall", "Agent", "ControlLoop")
LOW_CONFIDENCE = 0.6
Posture = Literal["protected", "unprotected", "unknown"]


class Link(Frozen):
    atom: str
    title: str
    direction: Literal["out", "in"]
    relation: str  # reads from "this atom" outwards or inwards, e.g. "is protected by"
    strength: int  # repo-map links this stands for
    folded: bool = False  # runs through plain code that the view folded away


class BondRelation(Frozen):
    source: str
    target: str
    type: str  # the repo map's edge type
    relation: str  # the phrase read from the source: "passes untrusted data to"
    count: int
    folded: bool = False


class Bond(Frozen):
    source: str
    target: str
    strength: int
    folded: bool  # every relation runs through plain code
    relations: list[BondRelation]


class PostureCard(Frozen):
    state: Posture
    controls: list[str] = []  # what protects it, by title
    why: str  # one sentence: what the scan found or did not find


class Atom(Frozen):
    id: str
    title: str
    role: str  # "Tool", "Entry point", ...
    kind: str  # the security view's kind: entry, guard, input, ai, sink, data, secret, infra, dependency
    molecule: str
    summary: str
    members: int = 1
    where: str = ""  # file:line, or the number of files for a group
    parts: list[str] = []  # for a group, what its first members are
    nested_title: str = ""
    nested: list[str] = []  # prompts this model call or agent uses
    nested_total: int = 0
    attrs: dict[str, JsonValue] = {}
    posture: PostureCard
    risk: str  # what could go wrong if there is no control
    findings: list[ViewFinding] = []
    finding_counts: dict[str, int] = {}
    worst: Severity | None = None
    found_by: str  # how the scan knows this atom exists
    inferred: bool = False  # labelled by a model, or low confidence
    links: list[Link] = []
    links_total: int = 0


class Molecule(Frozen):
    id: str
    title: str
    about: str
    atoms: list[str]


class AtomGraph(Frozen):
    format: str = FORMAT
    graph_nodes: int
    view_nodes: int
    molecules: list[Molecule]
    atoms: list[Atom]
    bonds: list[Bond]
    paths: list[FindingPath]
    notes: list[str] = []


# ------------------------------------------------------------------------------------ the card text


class Texts:
    """atoms.yaml, loaded once."""

    def __init__(self) -> None:
        data = yaml.safe_load(resources.files("vibesecure.graph").joinpath("atoms.yaml").read_text(encoding="utf-8"))
        self.molecules: dict[str, dict[str, str]] = data["molecules"]
        self.roles: dict[str, dict[str, str]] = data["roles"]
        self.operations: dict[str, dict[str, str]] = data["operations"]
        self.relations: dict[str, dict[str, str]] = data["relations"]
        self.max_parts = int(data["max_parts"])
        self.max_nested = int(data["max_nested"])


class _Fill(dict[str, str]):
    def __missing__(self, key: str) -> str:
        return "unknown"


def _text(value: JsonValue) -> str:
    if isinstance(value, list):
        return ", ".join(_text(v) for v in value) or "none"
    if isinstance(value, bool):
        return "yes" if value else "no"
    return str(value)


def role_key(n: ViewNode, texts: Texts) -> str:
    if n.kind == "guard":
        return "Guard"
    return n.type if n.type in texts.roles else "Other"


def _operation(n: ViewNode) -> str:
    """The operation of a call-site node: groups name it in the group key, single nodes in the label."""
    if n.id.startswith(("group:op:", "group:elsewhere:")):
        return n.id.split(":", 2)[2].split(":", 1)[0]  # group:op:<operation>:<package> and group:elsewhere:<operation>
    return n.label.split(":", 1)[0].strip()


def _base_title(n: ViewNode) -> str:
    """The view's label, with the long "not reached from a route, tool or untrusted input" shortened (the card says it in full)."""
    if n.id.startswith("group:elsewhere:"):
        return f"{n.label.split(' elsewhere', 1)[0]} elsewhere ({n.members})"
    return n.label


def describe(n: ViewNode, texts: Texts) -> tuple[str, str, str]:
    """(role title, summary, risk) of a view node."""
    key = role_key(n, texts)
    spec = texts.roles[key]
    fill = _Fill({k: _text(v) for k, v in n.attrs.items()})
    risk = spec["risk"]
    if key == "Operation":
        op = texts.operations.get(_operation(n), {})
        fill["operation_text"] = op.get("text", "does something risky")
        fill["operation_risk"] = op.get("risk", "Data that reaches this call decides what it does.")
        risk = fill["operation_risk"]
    if n.id.startswith("group:elsewhere:"):
        summary = f"{n.members} calls of this kind that no route, tool or untrusted input reaches in the view. They are listed below and in graph.db."
    elif n.members > 1:
        what = spec["role"].lower()
        summary = f"{n.members} similar {what}s grouped together ({n.label.rsplit(' (', 1)[0]}). The first ones are listed below; all of them are in graph.db."
    else:
        summary = spec["summary"].format_map(fill)
    return spec["role"], summary, risk


# ------------------------------------------------------------------------------------ posture


def _has(n: ViewNode, name: str) -> bool:
    return bool(n.attrs.get(name))


def judge_posture(n: ViewNode, key: str, controls: list[str], reaches: set[str], untrusted_in: bool) -> PostureCard:
    """Protected, unprotected or unknown, from what the view shows. `reaches` are the view types this
    atom can reach; `untrusted_in` is whether untrusted data is passed to it. Never guesses: where the
    scan has nothing to look for, the state is unknown."""

    def card(state: Posture, why: str) -> PostureCard:
        return PostureCard(state=state, controls=controls if state == "protected" else [], why=why)

    risky_targets = reaches & {"Operation", "Table", "Memory", "VectorStore", "MCPServer", "Tool", "LLMCall"}
    if controls and key not in ("Table", "Policy", "Credential", "Container", "CIWorkflow", "HarnessConfig", "Package"):
        return card("protected", "Protected by: " + ", ".join(controls[:3]) + ".")
    if key == "Endpoint":
        if risky_targets:
            return card("unprotected", "No authentication or guard found in front of this route, and it reaches sensitive code.")
        return card("unknown", "No guard found, but the route reaches nothing sensitive in the view.")
    if key in ("Tool", "Agent"):
        if risky_targets:
            return card("unprotected", "No approval or guard found in front of it, and it can reach sensitive code (see its links).")
        return card("unknown", "No approval found, and it reaches nothing risky in the view.")
    if key == "ControlLoop":
        if n.attrs.get("bounded") is False and not n.attrs.get("step_limit"):
            return card("unprotected", "The loop has no step limit.")
        if n.attrs.get("bounded") or n.attrs.get("step_limit"):
            return card("protected", "The loop is bounded.")
        return card("unknown", "Whether the loop is bounded could not be established.")
    if key in ("Operation", "Memory", "VectorStore", "LLMCall"):
        if untrusted_in:
            return card("unprotected", "Untrusted data is passed to it and no check on the way is recorded.")
        return card("unknown", "No untrusted data is passed to it in the view.")
    if key == "Source":
        return card("unknown", "The scan does not check input validation; see where this data goes.")
    if key == "Table":
        if n.attrs.get("rls_enabled") is True:
            return card("protected", f"Row-level security is on ({_text(n.attrs.get('policy_count', 0))} policies).")
        if n.attrs.get("rls_enabled") is False:
            return card("unprotected", "Row-level security is off.")
        return card("unknown", "Row-level security differs between these tables or could not be read.")
    if key == "Policy":
        return card("unprotected", "The policy is always true: it allows everyone.") if _has(n, "always_true") else card("unknown", "")
    if key == "Credential":
        if _has(n, "exposed_to_browser") or _has(n, "values_committed"):
            return card("unprotected", "Its value is committed to the repository or reaches the browser.")
        return card("protected", "Not committed and not sent to the browser.")
    if key == "Container":
        bad = [name.replace("_", " ") for name in ("runs_as_root", "privileged", "host_network", "baked_secrets") if _has(n, name)]
        if bad:
            return card("unprotected", "Risky settings: " + ", ".join(bad) + ".")
        return card("unknown", "No risky setting was found; image and exposure are listed in the details.")
    if key == "CIWorkflow":
        if _has(n, "unpinned_actions"):
            return card("unprotected", "Uses actions that are not pinned to a commit.")
        return card("unknown", "No unpinned action found.")
    if key == "HarnessConfig":
        if _has(n, "deny_rules"):
            return card("protected", "Deny rules are set.")
        if _has(n, "allow_rules"):
            return card("unprotected", "Allow rules are set with no deny rules.")
        return card("unknown", "No rules found.")
    if key == "MCPServer":
        return card("unprotected", "The server's package is not pinned.") if _has(n, "unpinned_package") else card("unknown", "No pinning problem found; its tools are listed in the links.")
    if key == "Package":
        return card("unprotected", "A scanner found a known vulnerability in it.")
    return card("unknown", "The scan has no control to look for on this kind of atom.")


# ------------------------------------------------------------------------------------ assembly


def _found_by(n: ViewNode) -> tuple[str, bool]:
    pct = f"{round(n.confidence * 100)}%"
    if n.resolved_by == "model":
        return f"Labelled by a model and checked against the code (confidence {pct}).", True
    if n.resolved_by == "live":
        return f"Read from a live system (confidence {pct}).", n.confidence < LOW_CONFIDENCE
    return ("Found directly in the code." if n.confidence >= LOW_CONFIDENCE else f"Found in the code, with low confidence ({pct})."), n.confidence < LOW_CONFIDENCE


def _where(n: ViewNode) -> str:
    if n.members > 1:
        return f"{n.attrs.get('files', '?')} file(s)"
    return f"{n.file}:{n.line}" if n.file else ""


def _prompt_line(p: ViewNode) -> list[str]:
    return list(p.parts) if p.members > 1 else [f"{p.label}  ({p.file}:{p.line})"]


def build_atom_graph(view: SecurityView) -> AtomGraph:
    texts = Texts()
    nodes = {n.id: n for n in view.nodes}
    keys = {i: role_key(n, texts) for i, n in nodes.items()}

    # Prompts that a model call or agent uses are listed on it; the rest are grouped by folder.
    parents: dict[str, list[str]] = defaultdict(list)
    for e in view.edges:
        for prompt, other in ((e.target, e.source), (e.source, e.target)):
            if keys.get(prompt) == "Prompt" and keys.get(other) in MODEL_USERS and other not in parents[prompt]:
                parents[prompt].append(other)
    nested: dict[str, list[ViewNode]] = defaultdict(list)
    for prompt, owners in parents.items():
        for owner in owners:
            nested[owner].append(nodes[prompt])
    absorbed = set(parents)
    loose = sorted(i for i, k in keys.items() if k == "Prompt" and i not in absorbed and nodes[i].members == 1)
    by_dir: dict[str, list[str]] = defaultdict(list)
    for i in loose:
        by_dir["/".join(nodes[i].file.split("/")[:-1][:MAX_PROMPT_DIR]) or "."].append(i)
    remap: dict[str, str] = {}
    synthetic: dict[str, ViewNode] = {}
    for directory, ids in by_dir.items():
        if len(ids) < 2:
            continue
        sid = f"group:prompts-in:{directory}"
        members = [nodes[i] for i in ids]
        counts: dict[str, int] = defaultdict(int)
        for m in members:
            for sev, c in m.finding_counts.items():
                counts[sev] += c
        worst = max((m.worst for m in members if m.worst), key=lambda s: SEVERITY_RANK[s], default=None)
        synthetic[sid] = ViewNode(
            id=sid, kind="ai", type="Prompt", label=f"prompts in {directory} ({len(ids)})", members=len(ids), sample=ids[:5],
            parts=[f"{m.label}  ({m.file}:{m.line})" for m in members[: texts.max_parts]], attrs={"files": len({m.file for m in members})},
            findings=[f for m in members for f in m.findings][:10], finding_counts=dict(counts), worst=worst,
            confidence=min(m.confidence for m in members), resolved_by="model" if any(m.resolved_by == "model" for m in members) else "static",
        )  # fmt: skip
        for i in ids:
            remap[i] = sid
    shown: dict[str, ViewNode] = {i: n for i, n in nodes.items() if i not in absorbed and i not in remap}
    shown.update(synthetic)
    for sid in synthetic:
        keys[sid] = "Prompt"

    # Bonds between the atoms that are shown, one per pair, with every relation kept.
    grouped: dict[tuple[str, str, str], list[tuple[int, int]]] = defaultdict(list)
    for e in view.edges:
        s, t = remap.get(e.source, e.source), remap.get(e.target, e.target)
        if s in shown and t in shown and s != t:
            grouped[(s, t, e.type)].append((e.count, e.hops))
    pairs: dict[tuple[str, str], list[BondRelation]] = defaultdict(list)
    out_types: dict[str, list[tuple[str, str]]] = defaultdict(list)
    in_types: dict[str, list[tuple[str, str]]] = defaultdict(list)
    for (s, t, typ), uses in sorted(grouped.items()):
        phrase = texts.relations.get(typ, {}).get("out", typ.replace("_", " "))
        pairs[(min(s, t), max(s, t))].append(BondRelation(source=s, target=t, type=typ, relation=phrase, count=sum(c for c, _ in uses), folded=typ == "reaches"))
        out_types[s].append((typ, t))
        in_types[t].append((typ, s))
    bonds = [Bond(source=r[0].source, target=r[0].target, strength=sum(x.count for x in r), folded=all(x.folded for x in r), relations=r)
             for _, r in sorted(pairs.items())]  # fmt: skip

    titles = {i: _base_title(n) for i, n in shown.items()}
    links: dict[str, list[Link]] = defaultdict(list)
    for b in bonds:
        for r in b.relations:
            inward = texts.relations.get(r.type, {}).get("in", f"is the target of ({r.type.replace('_', ' ')})")
            links[r.source].append(Link(atom=r.target, title=titles[r.target], direction="out", relation=r.relation, strength=r.count, folded=r.folded))
            links[r.target].append(Link(atom=r.source, title=titles[r.source], direction="in", relation=inward, strength=r.count, folded=r.folded))

    atoms: list[Atom] = []
    for i, n in shown.items():
        key = keys[i]
        role, summary, risk = describe(n, texts)
        controls = sorted({titles[t] for typ, t in out_types[i] if typ == "guarded_by"} | {titles[s] for typ, s in in_types[i] if typ == "approves"})
        reaches = {keys[t] for typ, t in out_types[i] if typ in ("reaches", "invokes", "delegates_to", "writes_to", "reads_from")}
        untrusted = any(typ == "passes_untrusted_to" for typ, _ in in_types[i])
        posture = judge_posture(n, key, controls, reaches, untrusted)
        if n.worst in (Severity.CRITICAL, Severity.HIGH) and posture.state != "unprotected":
            posture = PostureCard(state="unprotected", why=f"A {n.worst.value} finding is on it: {n.findings[0].title}")
        found, inferred = _found_by(n)
        own = sorted(links[i], key=lambda link: (-link.strength, link.direction, link.title))
        inside = sorted({line for p in nested.get(i, []) for line in _prompt_line(p)})
        atoms.append(Atom(
            id=i, title=titles[i], role=role, kind=n.kind, molecule=texts.roles[key]["molecule"], summary=summary, members=n.members,
            where=_where(n), parts=n.parts[: texts.max_parts] if n.members > 1 else [], nested_title="Prompts it uses" if inside else "",
            nested=inside[: texts.max_nested], nested_total=sum(p.members for p in nested.get(i, [])), attrs=n.attrs, posture=posture,
            risk=risk, findings=n.findings, finding_counts=n.finding_counts, worst=n.worst, found_by=found, inferred=inferred,
            links=own[:MAX_LINKS], links_total=len(own),
        ))  # fmt: skip
    atoms.sort(key=lambda a: (-(SEVERITY_RANK[a.worst] if a.worst else -1), a.title, a.id))
    molecules = []
    for mid, spec in texts.molecules.items():
        ids = [a.id for a in atoms if a.molecule == mid]
        if ids:
            molecules.append(Molecule(id=mid, title=spec["title"], about=spec["about"], atoms=ids))
    known = {a.id for a in atoms}
    paths = []
    for p in view.paths:
        seen: list[str] = []
        for i in p.nodes:
            i = remap.get(i, i)
            if i in known and i not in seen:
                seen.append(i)
        paths.append(p.model_copy(update={"nodes": seen}))
    notes = [*view.notes, f"{len(absorbed)} prompt(s) are listed on the model call or agent that uses them instead of as atoms."] if absorbed else list(view.notes)
    return AtomGraph(graph_nodes=view.graph_nodes, view_nodes=len(view.nodes), molecules=molecules, atoms=atoms, bonds=bonds, paths=paths, notes=notes)


__all__ = ["FORMAT", "Atom", "AtomGraph", "Bond", "Link", "Molecule", "PostureCard", "build_atom_graph"]
