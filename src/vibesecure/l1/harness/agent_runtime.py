"""Agent runtimes: a library the project calls that runs an agent with tools of its own (files, shell, web).

The project's code does not list those tools, so the tool stage never sees them. What the project can do
is limit them with a setting at the call (`allowed_tools=[]`, a read-only sandbox, a permission mode). This
stage notes, for each model call that goes through such a library, which of those settings appear in the
function that makes the call. It does not judge whether the setting is enough: a check reads the note.

A library counts as an agent runtime when the classifier's reading of it says it runs an agent (or
gives it a workspace), or classified it as an agent framework. The setting words are a fixed vocabulary
of what agent libraries call these options; a setting passed under another name is not seen, which is why
the check built on this asks for verification.
"""

import re
from typing import Any

from vibesecure.l1.capabilities import Capability
from vibesecure.l1.classify import ClassifiedPackage
from vibesecure.l1.resolve.callgraph import CodeGraph
from vibesecure.schema.graph import Node, NodeType

AGENTISH = re.compile(r"\b(agents?|workspace|coding assistant)\b", re.IGNORECASE)
RESTRICTION = re.compile(
    r"\b(allowed_tools|disallowed_tools|allowedTools|disallowedTools|permission_mode|permissionMode|sandbox|read_only|readOnly|"
    r"approval_policy|approvalPolicy|max_turns|maxTurns|tools\s*=\s*\[\s*\])", re.IGNORECASE,
)  # fmt: skip


def agent_packages(classified: list[ClassifiedPackage]) -> set[str]:
    return {
        c.key for c in classified
        if any(cap.tag == Capability.AGENT_FRAMEWORK for cap in c.capabilities) or AGENTISH.search(c.summary or "")
    }  # fmt: skip


def agent_runtime_facts(cg: CodeGraph, call_nodes: list[Node], classified: list[ClassifiedPackage]) -> dict[str, dict[str, Any]]:
    """Per model-call node id: the agent library it goes through and the limiting settings seen in the calling function."""
    packages = agent_packages(classified)
    out: dict[str, dict[str, Any]] = {}
    for node in call_nodes:
        package = str(node.attrs.get("package") or "")
        if node.type != NodeType.LLM_CALL or package not in packages:
            continue
        function = cg.definitions.get(node.id.split("#", 1)[0])
        parsed = cg.parsed.get(function.file) if function is not None else None
        text = parsed.source[function.start_byte : function.end_byte].decode("utf-8", errors="replace") if function is not None and parsed is not None else ""
        out[node.id] = {"library": package, "restrictions_seen": sorted({m.group(0).lower() for m in RESTRICTION.finditer(text)})}
    return out


__all__ = ["AGENTISH", "RESTRICTION", "agent_packages", "agent_runtime_facts"]
