"""The capability vocabulary: what a package or a call site lets the application do.

These tags describe capabilities, never products, so the vocabulary does not turn into a list of
SDKs. The model may propose a new tag (as `other` plus a name); proposals are recorded and shown,
but become real tags only when the vocabulary is changed by a person.
"""

from enum import StrEnum


class Capability(StrEnum):
    # AI
    LLM_CLIENT = "llm_client"
    EMBEDDING_CLIENT = "embedding_client"
    AGENT_FRAMEWORK = "agent_framework"
    TOOL_REGISTRY = "tool_registry"
    MEMORY_STORE = "memory_store"
    VECTOR_STORE = "vector_store"
    RETRIEVAL = "retrieval"
    PROMPT_TEMPLATE = "prompt_template"
    MCP_CLIENT = "mcp_client"
    MCP_SERVER = "mcp_server"
    LOCAL_INFERENCE = "local_inference"
    GUARDRAIL = "guardrail"
    # Execution
    CODE_EXEC = "code_exec"
    SHELL = "shell"
    BROWSER_AUTOMATION = "browser_automation"
    FILE_IO = "file_io"
    # Application
    HTTP_SERVER = "http_server"
    HTTP_CLIENT = "http_client"
    DB_CLIENT = "db_client"
    MESSAGE_QUEUE = "message_queue"
    AUTH = "auth"
    SECRETS_ACCESS = "secrets_access"
    DESERIALIZATION = "deserialization"
    SCHEDULER = "scheduler"
    OBSERVABILITY = "observability"
    TELEMETRY_EXPORT = "telemetry_export"
    # Defences and concurrency (decided 2026-10-28, D5)
    VALIDATION = "validation"
    SANITISATION = "sanitisation"
    AUTHORIZATION = "authorization"
    RATE_LIMITING = "rate_limiting"
    SANDBOXING = "sandboxing"
    CRYPTOGRAPHY = "cryptography"
    CONCURRENCY = "concurrency"
    # Anything else: the model names it in `proposed_tag`
    OTHER = "other"


DEFINITIONS: dict[Capability, str] = {
    Capability.LLM_CLIENT: "sends prompts to a language model and receives generated output (chat, completion, generate)",
    Capability.EMBEDDING_CLIENT: "turns text or images into embedding vectors",
    Capability.AGENT_FRAMEWORK: "orchestrates model calls, tools or several steps: agent loops, chains, graphs, planners",
    Capability.TOOL_REGISTRY: "defines or registers functions the model may call: tool schemas, function calling, tool decorators",
    Capability.MEMORY_STORE: "persists conversation history or long-term memory for a model or agent",
    Capability.VECTOR_STORE: "stores embeddings and answers similarity queries",
    Capability.RETRIEVAL: "finds documents or chunks to put into a model's context: search, ranking, RAG",
    Capability.PROMPT_TEMPLATE: "builds or manages prompts and message objects",
    Capability.MCP_CLIENT: "connects to Model Context Protocol servers and lists or calls their tools",
    Capability.MCP_SERVER: "exposes tools or resources over the Model Context Protocol",
    Capability.LOCAL_INFERENCE: "runs a model locally from weights (an inference runtime)",
    Capability.GUARDRAIL: "validates, filters or moderates model input or output",
    Capability.CODE_EXEC: "evaluates or executes code, or provides a sandbox for it",
    Capability.SHELL: "runs operating-system commands or subprocesses",
    Capability.BROWSER_AUTOMATION: "drives a browser or fetches rendered web pages",
    Capability.FILE_IO: "reads, writes or parses files and documents (pdf, docx, spreadsheets, archives)",
    Capability.HTTP_SERVER: "serves HTTP routes or endpoints",
    Capability.HTTP_CLIENT: "makes outbound HTTP or network requests",
    Capability.DB_CLIENT: "connects to or queries a database, including ORMs and query builders",
    Capability.MESSAGE_QUEUE: "queues, streams, publishes or runs background jobs",
    Capability.AUTH: "authentication or authorisation: tokens, sessions, OAuth, roles",
    Capability.SECRETS_ACCESS: "reads secrets or credentials from environment, vaults or key stores",
    Capability.DESERIALIZATION: "turns external bytes or text into objects in ways that can execute code (pickle, unsafe yaml)",
    Capability.SCHEDULER: "runs periodic or delayed jobs",
    Capability.OBSERVABILITY: "logging, tracing, metrics or telemetry kept inside the project's own systems",
    Capability.TELEMETRY_EXPORT: "sends usage, analytics, error or trace data about the app or its users to an outside service (analytics, error tracking, tracing exporters to a vendor)",
    Capability.VALIDATION: "checks that data has the expected shape, type or range and rejects what does not: schema and input validation",
    Capability.SANITISATION: "cleans or escapes data for a context: HTML sanitising, escaping, quoting, path and file name cleaning",
    Capability.AUTHORIZATION: "decides what an identified caller may do: roles, permissions, policies, ownership checks",
    Capability.RATE_LIMITING: "limits how often or how much something may be used: rate limits, quotas, throttling, spend limits",
    Capability.SANDBOXING: "runs untrusted code or commands in a restricted environment: containers, VMs, permission-limited runtimes",
    Capability.CRYPTOGRAPHY: "hashing, encryption, signing, signature checks, secure random numbers",
    Capability.CONCURRENCY: "runs work concurrently or guards shared state: threads, processes, tasks, locks, atomic operations",
    Capability.OTHER: "none of the above: put a short snake_case name in proposed_tag",
}

AI_CAPABILITIES = frozenset(
    {
        Capability.LLM_CLIENT, Capability.EMBEDDING_CLIENT, Capability.AGENT_FRAMEWORK,
        Capability.TOOL_REGISTRY, Capability.MEMORY_STORE, Capability.VECTOR_STORE,
        Capability.RETRIEVAL, Capability.PROMPT_TEMPLATE, Capability.MCP_CLIENT,
        Capability.MCP_SERVER, Capability.LOCAL_INFERENCE, Capability.GUARDRAIL,
    }
)  # fmt: skip
