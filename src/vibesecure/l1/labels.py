"""Use-site labelling: what does each library function the repo calls do?

The call graph knows every call into a package and the exact symbol called
(`langchain_core.language_models.BaseChatModel.astream`). A reviewed knowledge pack labels what it
covers; the rest is a `label_call` item for the user's coding agent, once per distinct symbol. Every
call site of a labelled symbol then becomes a graph node with no further question. An answer about a
package symbol is the same in every repo, so it is kept in the shared answer cache by package version
and reused by later scans.

Packages are never installed, so the label describes library behaviour we cannot read. What can be
checked is checked: a data argument must be a position or a keyword that appears at one of the call
sites, the confidence is capped, and the label records that it came from the agent.
"""

from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Literal, get_args

from vibesecure.cache.content_hash_cache import ContentHashCache
from vibesecure.l1.answers import AGENT_CONFIDENCE_CAP, AnswerStore
from vibesecure.l1.capabilities import Capability
from vibesecure.l1.classify import ClassifiedPackage
from vibesecure.l1.knowledge import CONFIDENCE, UnsafeArg, load_knowledge
from vibesecure.l1.inventory import Inventory
from vibesecure.l1.resolve import CodeGraph, ExternalCall
from vibesecure.l1.slices import RedactMap, build_slice
from vibesecure.l1.untrusted import fence
from vibesecure.schema.evidence import Frozen

SITES_PER_SYMBOL = 2
STDLIB = "stdlib:python"

Operation = Literal[
    "llm_call", "embedding", "model_config", "tool_binding", "tool_definition", "agent_run",
    "prompt_build", "vector_query", "vector_write", "mcp_client", "mcp_server", "code_exec",
    "shell", "deserialize", "http_request", "db_read", "db_write", "file_read", "file_write",
    "secret_read", "auth_check", "route", "dependency", "queue", "log", "none",
    "validate", "sanitise", "authorize", "rate_limit", "sandbox", "crypto", "spawn_task", "lock", "atomic_op",
]  # fmt: skip
Failure = Literal["raises", "returns_false", "returns_nothing", "unknown"]
Neutralises = Literal["sql", "html", "shell", "path", "filename", "url", "prompt", "other"]

DEFINITIONS: dict[str, str] = {
    "llm_call": "sends a prompt or messages to a language model and gets its output back (chat, completion, generate, invoke, stream)",
    "embedding": "turns text or images into embedding vectors through a model",
    "model_config": "creates or configures a client for a language or embedding model: chooses the model, provider, key or sampling settings, without sending a prompt (clients for HTTP, databases or vector stores are not model clients)",
    "tool_binding": "gives a model a set of tools or functions it may ask to call",
    "tool_definition": "turns a function or schema into a tool that a model can call (a tool decorator, tool class or tool spec)",
    "agent_run": "runs an agent, chain or graph from a framework that itself loops over model calls and tool calls",
    "prompt_build": "builds a prompt, chat message or prompt template that will be sent to a model",
    "vector_query": "searches stored embeddings or documents by similarity",
    "vector_write": "stores, updates or deletes embeddings or documents in a vector store",
    "mcp_client": "connects to a Model Context Protocol server, or lists or calls its tools",
    "mcp_server": "defines a Model Context Protocol server, tool, prompt or resource",
    "code_exec": "evaluates or executes code: eval, exec, compile, a code interpreter or a sandbox run",
    "shell": "runs an operating-system command or subprocess",
    "deserialize": "turns bytes or text into objects in a way that can run code while loading (pickle, marshal, yaml without a safe loader); parsing plain data such as JSON or CSV is none",
    "http_request": "sends a request over the network to another service",
    "db_read": "reads rows or documents from a database",
    "db_write": "writes, updates or deletes rows in a database, or runs arbitrary SQL",
    "file_read": "reads a file from disk",
    "file_write": "writes, moves or deletes a file on disk",
    "secret_read": "reads a secret, credential or environment variable",
    "auth_check": "verifies identity or permissions: checks a token, password, session or role",
    "route": "registers an HTTP route or request handler",
    "dependency": "declares a dependency that a web framework runs before a handler (dependency injection)",
    "queue": "publishes or consumes a message, event or background job",
    "log": "writes a log line, trace or metric",
    "validate": "checks that data has the expected shape, type or range and rejects or reports what does not: schema validation, input validation",
    "sanitise": "cleans or escapes data so it is safe in a particular context: HTML escaping, SQL or shell quoting, path or file name cleaning (say which in neutralises)",
    "authorize": "decides whether an already identified caller may do a specific thing: a role, permission, ownership or policy check (checking who the caller is is auth_check)",
    "rate_limit": "limits how often or how much a caller, key or action may be used: rate limiting, quotas, throttling, spend or token limits",
    "sandbox": "runs untrusted code or commands inside a restricted environment: a container, a VM, a permission-limited interpreter",
    "crypto": "cryptographic work: hashing, encrypting, signing, verifying signatures, secure random numbers, constant-time comparison",
    "spawn_task": "starts work that runs concurrently with the caller: a thread, a process, an async task or a background job",
    "lock": "creates or takes a lock, semaphore or other mutual-exclusion guard",
    "atomic_op": "an operation made to be atomic: a database transaction, a compare-and-swap, an atomic increment or an upsert meant to avoid a race",
    "none": "none of the above: data handling, formatting, typing, utilities",
}

# Labels that, if wrong, would create or hide a serious finding: they get a second opinion.
# Packages whose classification shows none of these are not labelled (logging, formatting, ...).
RELEVANT = frozenset(Capability) - {Capability.OBSERVABILITY, Capability.TELEMETRY_EXPORT, Capability.SCHEDULER, Capability.OTHER}


class SymbolLabelOut(Frozen):
    """One label as checked by `_verified` (the shape the agent's `label_call` answer is converted to)."""

    id: str
    operation: Operation
    returns_external_data: bool
    data_arguments: list[str]
    confidence: float
    failure: Failure = "unknown"  # defaults keep answers recorded before these fields existed valid
    neutralises: list[Neutralises] = []


class SymbolLabel(Frozen):
    package: str  # inventory key, or "stdlib:<module>"
    symbol: str
    derived: bool
    operation: Operation
    returns_external_data: bool = False
    data_arguments: list[str] = []
    confidence: float = 0.0
    model: str = ""
    notes: list[str] = []
    failure: Failure = "unknown"
    neutralises: list[Neutralises] = []
    unsafe_args: list[UnsafeArg] = []  # arguments that make the call unsafe (knowledge packs)
    source: Literal["knowledge", "agent"] = "agent"
    knowledge_status: str = ""  # drafted or reviewed, for a label from a knowledge pack


@dataclass
class LabelResult:
    labels: dict[tuple[str, str, bool], SymbolLabel] = field(default_factory=dict)
    from_knowledge: int = 0  # symbols labelled from a knowledge pack
    from_agent: int = 0  # symbols labelled by the user's coding agent (this scan's answers or the shared cache)
    unresolved: list[str] = field(default_factory=list)  # "package: symbol (why)"
    skipped_packages: list[str] = field(default_factory=list)  # classified with nothing worth labelling
    note: str = ""

    def get(self, ext: ExternalCall) -> SymbolLabel | None:
        return self.labels.get((label_package(ext), ext.symbol, ext.derived))

    def by_source(self) -> dict[str, int]:
        """How many labels each kind of source gave: knowledge pack or the user's coding agent."""
        counts: dict[str, int] = {}
        for label in self.labels.values():
            counts[label.source] = counts.get(label.source, 0) + 1
        return dict(sorted(counts.items()))


def label_package(ext: ExternalCall) -> str:
    """The unit symbols are grouped and cached by: the package, or the standard-library module."""
    if ext.package == STDLIB:
        return "stdlib:" + ext.symbol.split(".", 1)[0]
    return ext.package or ""


@dataclass(frozen=True)
class LabelContext:
    root: Path
    cache: ContentHashCache | None = None
    redact: RedactMap = field(default_factory=dict)
    answers: AnswerStore | None = None  # the user's coding agent's answers to earlier pending items


def _wanted(package: str, classified: dict[str, ClassifiedPackage]) -> bool:
    if package.startswith("stdlib:"):
        return True  # the standard library is not classified; whatever is called may need a label
    c = classified.get(package)
    if c is None or c.status == "not_applicable":
        return False
    if c.status in ("classified", "conflicting"):
        return any(x.tag in RELEVANT for x in c.capabilities)
    return True  # not classified: label rather than lose a model call or a shell


def _content(package: str, version: str, batch: list[tuple[str, str, bool, list[ExternalCall]]], ctx: LabelContext) -> tuple[str, dict[str, str]]:
    """The batch as text for the model, plus the call-site text per symbol id (for checks)."""
    parts: list[str] = []
    site_text: dict[str, str] = {}
    for sid, symbol, derived, calls in batch:
        how = " (on a value made from it)" if derived else ""
        lines = [f"{sid} `{symbol}`{how}"]
        seen: set[tuple[str, int]] = set()
        texts: list[str] = []
        for call in calls:
            if len(seen) >= SITES_PER_SYMBOL or (call.file, call.start_line) in seen:
                continue
            seen.add((call.file, call.start_line))
            sl = build_slice(ctx.root, call.file, call.start_line, call.end_line, ctx.redact, context=2)
            if sl is not None:
                lines.append(f"  call site in {call.file}:\n{sl.numbered}")
                texts.append(sl.text)
        site_text[sid] = "\n".join(texts)
        parts.append("\n".join(lines))
    body = fence("\n\n".join(parts), "symbols")
    return f"Library: {package}" + (f" {version}" if version else "") + "\n\n" + body, site_text


def _verified(out: SymbolLabelOut, site: str) -> tuple[list[str], list[str]]:
    """Keep data arguments the code can show: positions, or keyword names present at a site."""
    kept, notes = [], []
    for arg in out.data_arguments[:6]:
        a = arg.strip()
        if a.isdigit() or (a.isidentifier() and a in site):
            kept.append(a)
        elif a:
            notes.append(f"argument '{a[:40]}' not seen at the call sites")
    return kept, notes


def _apply_agent_labels(result: "LabelResult", grouped: dict[str, dict[tuple[str, bool], list[ExternalCall]]], ctx: LabelContext, versions: dict[str, str]) -> None:
    """Labels the user's coding agent gave (this scan's answers, then the shared cache). Data arguments must be positions
    or names seen at a call site, confidence is capped, and the label says where it came from."""
    assert ctx.answers is not None
    for pkg in sorted(grouped):
        for (symbol, derived), calls in sorted(grouped[pkg].items()):
            if (pkg, symbol, derived) in result.labels:
                continue  # a reviewed knowledge pack outranks an agent
            answer = ctx.answers.label(pkg, symbol, versions.get(pkg, ""))
            if answer is None:
                continue
            _, site_text = _content(pkg, "", [("S1", symbol, derived, calls)], ctx)
            args, notes = _verified(SymbolLabelOut(id="S1", operation=answer.operation, returns_external_data=answer.returns_external_data,
                                                   data_arguments=answer.data_arguments, confidence=answer.confidence), site_text.get("S1", ""))  # fmt: skip
            result.labels[(pkg, symbol, derived)] = SymbolLabel(
                package=pkg, symbol=symbol, derived=derived, operation=answer.operation, returns_external_data=answer.returns_external_data,
                data_arguments=args, confidence=max(0.0, min(AGENT_CONFIDENCE_CAP, answer.confidence)), notes=notes, failure=answer.failure,
                neutralises=answer.neutralises if answer.operation in ("sanitise", "validate") else [], source="agent",
            )  # fmt: skip
            result.from_agent += 1


def label_symbols(
    code_graph: CodeGraph | None,
    inventory: Inventory,
    classified: list[ClassifiedPackage],
    ctx: LabelContext,
) -> LabelResult:
    result = LabelResult()
    if code_graph is None or not code_graph.externals:
        return result
    grouped: dict[str, dict[tuple[str, bool], list[ExternalCall]]] = defaultdict(lambda: defaultdict(list))
    for ext in code_graph.externals:
        pkg = label_package(ext)
        if pkg:
            grouped[pkg][(ext.symbol, ext.derived)].append(ext)
    # Reviewed knowledge first: a call a pack covers needs no question.
    kb = load_knowledge(frozenset(get_args(Operation)))
    for pkg in sorted(grouped):
        for symbol, derived in sorted(grouped[pkg]):
            entry = kb.match(pkg, symbol)
            if entry is not None:
                result.labels[(pkg, symbol, derived)] = SymbolLabel(
                    package=pkg, symbol=symbol, derived=derived, operation=entry.operation,  # type: ignore[arg-type]
                    returns_external_data=entry.returns_external_data, data_arguments=list(entry.data_arguments),
                    confidence=CONFIDENCE[entry.status], failure=entry.failure, neutralises=list(entry.neutralises),
                    unsafe_args=list(entry.unsafe_args), source="knowledge", knowledge_status=entry.status, notes=[entry.why],
                )  # fmt: skip
                result.from_knowledge += 1
    if ctx.answers is not None:
        versions = {pk.key: (pk.versions[-1] if pk.versions else "") for pk in inventory.packages}
        _apply_agent_labels(result, grouped, ctx, versions)
    by_key = {c.key: c for c in classified}
    result.skipped_packages = [pkg for pkg in sorted(grouped) if not _wanted(pkg, by_key)]
    if any((pkg, s, d) not in result.labels for pkg in grouped if _wanted(pkg, by_key) for s, d in grouped[pkg]):
        result.note = "the rest of the library calls wait for your coding agent (label_call items)"
    return result


def summary(result: LabelResult) -> str:
    if result.note and not result.labels:
        return result.note
    ops: dict[str, int] = defaultdict(int)
    for label in result.labels.values():
        ops[label.operation] += 1
    shown = ", ".join(f"{v} {k}" for k, v in sorted(ops.items(), key=lambda kv: -kv[1]) if k != "none")
    return (
        f"{len(result.labels)} library functions labelled ({result.from_knowledge} from knowledge packs, {result.from_agent} by your coding agent"
        + (f", {len(result.unresolved)} unresolved" if result.unresolved else "")
        + f"): {shown or 'nothing security-relevant'}"
        + (f"; {result.note}" if result.note else "")
    )


__all__ = ["DEFINITIONS", "LabelContext", "LabelResult", "SymbolLabel", "label_package", "label_symbols", "summary"]
