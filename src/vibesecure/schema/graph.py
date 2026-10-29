"""Graph node and edge schemas. Type names come from the Search Phase Graph (Repo graph node)."""

from enum import StrEnum

from pydantic import JsonValue

from vibesecure.schema.evidence import Confidence, Evidence, Frozen, ResolvedBy


class NodeType(StrEnum):
    # App
    ENDPOINT = "Endpoint"
    MIDDLEWARE = "Middleware"
    HANDLER = "Handler"
    FUNCTION = "Function"
    CLASS = "Class"  # a class definition; constructor calls point at it
    MODULE = "Module"  # a source file; the source end of an `imports` edge
    RUNTIME_INPUT = "RuntimeInput"  # what the program takes from outside when it runs: an env var, config key, CLI flag (P3)
    SHARED_STATE = "SharedState"  # a module variable or class attribute that functions write; shared by whatever runs them concurrently (P4)
    COMPONENT = "Component"  # an app, service or package of the repo: a folder with its own manifest (decided 2026-10-28, P1)
    DATASTORE = "Datastore"
    TABLE = "Table"
    POLICY = "Policy"
    EXTERNAL_API = "ExternalAPI"
    SOURCE = "Source"  # untrusted data entering the program: request input, tool input, model output, web content
    OPERATION = "Operation"  # a call that does something risky: shell, code execution, a database write, ...
    # AI
    AGENT = "Agent"
    LLM_CALL = "LLMCall"
    PROMPT = "Prompt"
    TOOL = "Tool"
    MCP_SERVER = "MCPServer"
    PLUGIN_SKILL = "PluginSkill"
    VECTOR_STORE = "VectorStore"
    CONTEXT_ASSEMBLY = "ContextAssembly"
    MEMORY = "Memory"
    CONTROL_LOOP = "ControlLoop"
    CRITIC = "Critic"
    FEEDBACK_SINK = "FeedbackSink"
    MODEL_CONFIG = "ModelConfig"
    APPROVAL_GATE = "ApprovalGate"
    SANDBOX = "Sandbox"
    LOG_SINK = "LogSink"
    # Infra
    PACKAGE = "Package"
    CREDENTIAL = "Credential"
    CONTAINER = "Container"
    CI_WORKFLOW = "CIWorkflow"
    DEPLOY_TARGET = "DeployTarget"
    HARNESS_CONFIG = "HarnessConfig"


class EdgeType(StrEnum):
    INVOKES = "invokes"
    GUARDED_BY = "guarded_by"
    READS_FROM = "reads_from"
    WRITES_TO = "writes_to"
    PASSES_UNTRUSTED_TO = "passes_untrusted_to"
    AUTHENTICATES_WITH = "authenticates_with"
    RETRIEVES_FROM = "retrieves_from"
    INGESTS_INTO = "ingests_into"
    DELEGATES_TO = "delegates_to"
    EGRESSES_TO = "egresses_to"
    IMPORTS = "imports"
    PERSISTS_TO = "persists_to"
    SUMMARIZES = "summarizes"
    CRITIQUES = "critiques"
    APPROVES = "approves"
    SPAWNS = "spawns"
    FALLS_BACK_TO = "falls_back_to"
    LOGS_TO = "logs_to"
    READS_INPUT = "reads_input"  # a function or file reads a runtime input (P3)


class Annotations(Frozen):
    """Per node/edge attributes from the design: trust, permissions, confirmation, provenance."""

    trust_level: str | None = None
    permission_scope: str | None = None
    confirmation_required: bool | None = None
    evidence: Evidence
    confidence: Confidence
    resolved_by: ResolvedBy
    findings: list[str] = []
    attrs: dict[str, JsonValue] = {}


class Node(Annotations):
    id: str
    type: NodeType
    name: str
    # Set when L0 could not scan this node's file (unsupported language, generated, binary, vendored).
    unscanned_reason: str | None = None


class Edge(Annotations):
    source: str
    target: str
    type: EdgeType
