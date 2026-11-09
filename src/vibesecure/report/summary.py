"""The plain-language overview at the top of graph.html: what the AI can do, and what to fix first.

`build_facts` gathers the facts from the scan, in code: counts, the tools and what each can do, the AI
components, and the findings grouped by check with a few examples each. The page's wording is built
from those facts (`fixed_wording`).
"""

import re
from collections import Counter, defaultdict
from collections.abc import Sequence
from pathlib import PurePosixPath
from typing import Any, cast

from vibesecure.graph.store import GraphStore
from vibesecure.l2.catalogue_loader import load_catalogue
from vibesecure.schema.evidence import Frozen
from vibesecure.schema.finding import Finding, Severity
from vibesecure.schema.graph import Node, NodeType

RANK = {Severity.CRITICAL: 0, Severity.HIGH: 1, Severity.MEDIUM: 2, Severity.LOW: 3, Severity.INFO: 4}
EXAMPLES = 4
MAX_TOOLS = 20

OPERATION_WORDS = {
    "shell": "run commands on the machine", "code_exec": "run code it is given", "file_write": "write or delete files", "file_read": "read files",
    "http_request": "make web requests", "db_write": "change data in a database", "db_read": "read data from a database",
    "secret_read": "read secrets and settings", "queue": "send background jobs or messages", "vector_write": "write to a vector store",
    "vector_query": "search a vector store", "mcp_client": "call other tools over MCP", "deserialize": "load objects from data (can run code)",
}  # fmt: skip


def _where(f: Finding) -> str:
    return f"{f.evidence.file}:{f.evidence.start_line}"


def _group_key(f: Finding) -> str:
    return f"osv:{_package_of(f)}" if f.check_id == "osv.vulnerable-dependency" else f.check_id


def _package_of(f: Finding) -> str:
    """"next 16.2.4" from "next 16.2.4: GHSA-...": the package and version a vulnerability finding is about."""
    return f.title.split(":")[0].strip()[:80]


def plural(n: int, one: str, many: str) -> str:
    return f"{n} {one if n == 1 else many}"


_AGENTISH = re.compile(r"\b(agents?|workspace|coding assistant)\b", re.IGNORECASE)


def _agent_libraries(nodes: list[Node], used: set[str]) -> list[dict[str, Any]]:
    """Libraries the model calls go through that run an agent with its own built-in tools (shell, files, ...): the project's code
    does not list those tools, so "no tools defined" must not be read as "no tools". Decided from the classifier's reading of the package."""
    seen: dict[str, set[str]] = defaultdict(set)  # library -> limiting settings seen at its calls
    for n in nodes:
        rt = n.attrs.get("agent_runtime")
        if n.type == NodeType.LLM_CALL and isinstance(rt, dict):
            limits = rt.get("restrictions_seen")
            seen[str(rt.get("library"))].update(str(x) for x in (limits if isinstance(limits, list) else []))
    out: list[dict[str, Any]] = []
    for n in nodes:
        if n.type != NodeType.PACKAGE or n.id.removeprefix("pkg:").replace("/", ":", 1) not in used:
            continue
        caps = n.attrs.get("capabilities")
        tags = {str(c.get("tag")) for c in caps if isinstance(c, dict)} if isinstance(caps, list) else set()
        summary = " ".join(str(n.attrs.get("summary") or "").split())
        if "agent_framework" in tags or _AGENTISH.search(summary):
            key = n.id.removeprefix("pkg:").replace("/", ":", 1)
            out.append({"name": n.name[:60], "what": summary[:200], "limits_seen": sorted(seen.get(key, set()))[:6]})
    return out[:6]


def _tool(t: Node) -> dict[str, Any]:
    caps = t.attrs.get("capabilities")
    can = ", ".join(OPERATION_WORDS.get(str(c), str(c)) for c in caps[:4]) if isinstance(caps, list) else ""
    return {"name": t.name[:80], "can": can, "privilege": str(t.attrs.get("privilege", "none")), "asks_for_approval": bool(t.attrs.get("needs_approval")),
            "where": f"{t.evidence.file}:{t.evidence.start_line}"}  # fmt: skip



MAX_COMPONENTS = 10
MAX_SOURCES = 8  # a model call whose prompt comes from more places than this sits in a shared helper: its record is the union of its callers


def _component_key(path: str) -> str:
    parts = PurePosixPath(path).parts
    return "/".join(parts[:2]) if len(parts) > 2 else (parts[0] if len(parts) == 2 else ".")


def _clean_prompt(text: str) -> str:
    text = re.sub(r"^\s*[rbfRBF]*(\"{3}|\'{3}|\"|\'|`)", "", text.strip())
    return " ".join(text.split())[:220]


def _components(nodes: list[Node]) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """The AI parts of the project, grouped by folder: what each calls, is told, takes in and passes on.

    A model call that sits in a helper shared by many callers (its prompt comes from more than MAX_SOURCES
    places) is not described by its own record, which would be the union of everything that calls it: it is
    counted and named as a shared helper instead, and the prompts come from the prompt text in the folder."""
    by_id = {n.id: n for n in nodes}
    calls = [n for n in nodes if n.type == NodeType.LLM_CALL]
    prompts = [n for n in nodes if n.type == NodeType.PROMPT]
    groups: dict[str, list[Node]] = defaultdict(list)
    for c in calls:
        groups[_component_key(c.evidence.file)].append(c)
    out: list[dict[str, Any]] = []
    helpers: Counter[str] = Counter()
    for key, members in sorted(groups.items(), key=lambda kv: (-len(kv[1]), kv[0]))[:MAX_COMPONENTS]:
        libs: Counter[str] = Counter(str(c.attrs.get("package")) for c in members if c.attrs.get("package"))
        trusts: Counter[str] = Counter()
        reaches: Counter[str] = Counter()
        tool_ids: set[str] = set()
        memory: set[str] = set()
        unbounded = 0
        for c in members:
            if not isinstance(c.attrs.get("harness"), dict):
                continue
            h = cast(dict[str, Any], c.attrs["harness"])
            segments = [s for s in h.get("segments", []) if isinstance(s, dict)]
            if any(len(s.get("sources", [])) > MAX_SOURCES for s in segments):
                helpers[str(h.get("output", {}).get("in_function", c.name)).split("::")[-1]] += 1
            else:
                for s in segments:
                    trusts.update(t for t in s.get("trusts", []) if t != "repo")
            for r in (h.get("output") or {}).get("reaches", []):
                if isinstance(r, dict) and r.get("operation") in OPERATION_WORDS:
                    reaches[OPERATION_WORDS[str(r["operation"])]] += 1
            tool_ids.update(str(t.get("id")) for t in h.get("tools", []) if isinstance(t, dict))
            memory.update(str(m.get("name")) for m in h.get("memory", []) if isinstance(m, dict))
            controls = h.get("controls") or {}
            unbounded += bool(controls.get("loop")) and controls.get("bounded") is not True
        mine = [p for p in prompts if _component_key(p.evidence.file) == key and len(_clean_prompt(str(p.attrs.get("excerpt") or ""))) >= 25]
        seen: set[str] = set()
        excerpts = []
        for p in sorted(mine, key=lambda p: (-len(str(p.attrs.get("excerpt") or "")), p.id)):
            text = _clean_prompt(str(p.attrs.get("excerpt") or ""))
            if text[:60] not in seen:
                seen.add(text[:60])
                excerpts.append({"where": f"{p.evidence.file}:{p.evidence.start_line}", "text": text})
            if len(excerpts) == 3:
                break
        out.append({
            "id": key, "model_calls": len(members), "files": len({c.evidence.file for c in members}), "libraries": dict(libs.most_common(3)),
            "prompts": len(mine), "prompt_examples": excerpts, "takes_in": sorted(trusts), "passes_output_to": dict(reaches.most_common(4)),
            "tools": [_tool(by_id[t]) for t in sorted(tool_ids) if t in by_id][:6], "memory": sorted(memory)[:4], "loops_without_a_limit": unbounded,
            "agents": [a.name[:60] for a in nodes if a.type == NodeType.AGENT and _component_key(a.evidence.file) == key][:4],
        })  # fmt: skip
    return out, {"calls": sum(helpers.values()), "examples": [n for n, _ in helpers.most_common(3)]}


def build_facts(store: GraphStore, findings: Sequence[Finding], name: str) -> dict[str, Any]:
    """Everything the overview says, as plain data. Nothing here is written by a model."""
    counts = Counter(f.severity.value for f in findings)
    catalogue = {s.id: s for s in load_catalogue()}
    groups: dict[str, list[Finding]] = defaultdict(list)
    for f in findings:
        groups[_group_key(f)].append(f)  # a vulnerable package is one group per package, not one for every package
    grouped: list[dict[str, Any]] = []
    for check_id, items in groups.items():
        items.sort(key=lambda f: (RANK[f.severity], f.evidence.file, f.evidence.start_line))
        spec = catalogue.get(items[0].check_id)
        package = _package_of(items[0]) if check_id.startswith("osv:") else ""
        title = f"{package}: {plural(len(items), 'known vulnerability', 'known vulnerabilities')}" if package else (spec.title if spec else items[0].title.split(":")[0][:100])
        grouped.append({
            "id": check_id, "title": title, "severity": items[0].severity.value, "count": len(items),
            "files": len({f.evidence.file for f in items}), "layer": items[0].layer.value,
            "by_severity": {k: n for k, n in Counter(f.severity.value for f in items).most_common() if n},
            "fix_hint": (f"Upgrade {package.split(' ')[0]} to a version that fixes these (the advisory ids are in the examples)." if package
                         else " ".join(spec.fix_template.split())[:240] if spec and spec.fix_template else ""),
            "examples": [{"where": _where(f), "what": " ".join(f.message.split())[:160]} for f in items[:EXAMPLES]],
        })  # fmt: skip
    grouped.sort(key=lambda g: (RANK[Severity(g["severity"])], -g["count"], g["id"]))

    nodes = list(store.nodes())
    calls = [n for n in nodes if n.type == NodeType.LLM_CALL]
    components, helpers = _components(nodes)
    called = {str(t["id"]) for n in calls if isinstance(n.attrs.get("harness"), dict) for t in cast(dict[str, Any], n.attrs["harness"]).get("tools", []) if isinstance(t, dict)}
    # A tool is a function a model can call. A function that merely receives a callback, or that nothing hands to a model, is not one.
    tools = [n for n in nodes if n.type == NodeType.TOOL and (n.id in called or n.attrs.get("privilege") not in (None, "none") or n.attrs.get("capabilities"))]
    agents = [n for n in nodes if n.type == NodeType.AGENT]
    packages = Counter(str(n.attrs.get("package")) for n in calls if n.attrs.get("package"))
    agent_libraries = _agent_libraries(nodes, set(packages))
    actions: dict[str, list[str]] = defaultdict(list)
    for n in nodes:
        op = n.attrs.get("operation")
        if n.type == NodeType.OPERATION and isinstance(op, str) and op in OPERATION_WORDS:
            actions[op].append(f"{n.evidence.file}:{n.evidence.start_line}")
    return {
        "project": name,
        "counts": {k: counts[k] for k in ("critical", "high", "medium", "low", "info") if counts[k]},
        "total_findings": len(findings),
        "ai": {
            "model_calls": len(calls), "agents": [{"name": a.name[:80], "where": f"{a.evidence.file}:{a.evidence.start_line}"} for a in agents[:8]],
            "agent_count": len(agents), "libraries": dict(packages.most_common(6)), "agent_libraries": agent_libraries, "prompts": sum(1 for n in nodes if n.type == NodeType.PROMPT),
        },
        "tools": [_tool(t) for t in tools[:MAX_TOOLS]],
        "tool_count": len(tools), "components": components, "shared_helpers": helpers,
        "actions": [{"what": OPERATION_WORDS[op], "count": len(w), "examples": sorted(w)[:3]} for op, w in sorted(actions.items(), key=lambda kv: -len(kv[1]))],
        "groups": grouped,
    }


# ------------------------------------------------------------------------------------ the wording


class GroupText(Frozen):
    id: str
    meaning: str  # what this problem means for this project, in plain words
    action: str  # what to do about it


class ComponentText(Frozen):
    id: str
    what_it_does: str  # what this part of the project uses the AI for, from its prompts and what it passes the answers to


class Narration(Frozen):
    headline: str  # the verdict in one or two sentences
    ai_summary: str  # what the AI in this project can do and what it can reach
    groups: list[GroupText]
    components: list["ComponentText"] = []


def empty_facts(name: str) -> dict[str, Any]:
    return {"project": name, "counts": {}, "total_findings": 0, "ai": {"model_calls": 0, "agents": [], "agent_count": 0, "libraries": {}, "agent_libraries": [], "prompts": 0},
            "tools": [], "tool_count": 0, "actions": [], "groups": [], "components": [], "shared_helpers": {"calls": 0, "examples": []}}  # fmt: skip


def page_summary(facts: dict[str, Any], narration: Narration, source: str) -> dict[str, Any]:
    """What the page embeds: the facts, the wording and where the wording came from."""
    return {"facts": facts, "narration": narration.model_dump(mode="json"), "source": source}


def fixed_wording(facts: dict[str, Any]) -> Narration:
    """What the page says. Built from the facts only."""
    counts = facts["counts"]
    total = facts["total_findings"]
    parts = ", ".join(f"{n} {k}" for k, n in counts.items())
    headline = f"{total} issue(s) found in {facts['project']}: {parts}." if total else f"No issues found in {facts['project']}."
    ai = facts["ai"]
    summary = (f"This project makes {ai['model_calls']} model call(s)" + (f" and has {ai['agent_count']} agent(s)" if ai["agent_count"] else "")
               + (f"; the AI can use {facts['tool_count']} tool(s)." if facts["tool_count"] else "; no tools are defined in the project's code.")
               + (" It starts agents through " + ", ".join(a["name"] for a in ai["agent_libraries"]) + ", which come with their own built-in tools." if ai["agent_libraries"] else ""))  # fmt: skip
    return Narration(headline=headline, ai_summary=summary, groups=[fixed_group(g) for g in facts["groups"]], components=[fixed_component(c) for c in facts["components"]])


def fixed_group(g: dict[str, Any]) -> GroupText:
    first = g["examples"][0]["what"] if g["examples"] else g["title"]
    return GroupText(id=g["id"], meaning=first, action=g["fix_hint"] or "Open the first example and decide whether it matters in your project.")


def fixed_component(c: dict[str, Any]) -> ComponentText:
    libs = ", ".join(c["libraries"]) or "a model library"
    return ComponentText(id=c["id"], what_it_does=f"{c['model_calls']} model call(s) in {c['id']}, through {libs}.")


def narrate(facts: dict[str, Any]) -> tuple[Narration, str]:
    """(the wording, where it came from). Built from the facts; never raises."""
    return fixed_wording(facts), "fixed wording"
