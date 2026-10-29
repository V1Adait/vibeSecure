"""Typed prompt segments: where in a model call a piece of input lands, and what it is (D8).

A check needs to tell "attacker text sits in the system instructions" from "attacker text sits in a
user message", and "database rows were put in the system prompt" from "rows were put in a user
message". Every path into a model call has two facts:

- the **segment**, where it lands:
  - `system`: instructions, the system prompt, a developer message;
  - `user`: a user message or query;
  - `assistant`: a model's earlier reply kept in the history;
  - `tool_result`: a tool's result given back in a tool message;
  - `messages`: a list of messages whose roles are not visible here (built elsewhere);
  - `input`: the prompt or input text, where nothing in the code says which role it plays.
- the **content kind**, what it is: `text` (written in the repo), `context` (fetched: retrieved
  documents, a web page, file or database contents, an MCP response, a secret read), `tool_result`,
  `model_output` (another model call's answer), `parameter` (an entry point's input), `value`.

The segment comes from the role written beside the content (`{"role": "system", "content": x}`,
`SystemMessage(x)`), else from the name of the argument it was given as (`system=`, `instructions=`,
`messages=`, `prompt=`), else it is `input`. The basis is recorded with it. Names are conventions
across the usual SDKs, used only to type a segment; a name nobody uses gives `input`, never a wrong
role. A knowledge pack can state the roles of a library's arguments exactly; that is not wired in yet.
"""

import re

ROLE_WORDS = {
    "system": "system", "developer": "system", "user": "user", "human": "user", "assistant": "assistant",
    "ai": "assistant", "model": "assistant", "tool": "tool_result", "function": "tool_result",
}  # fmt: skip
SYSTEM_KEYS = frozenset({"system", "system_prompt", "system_message", "system_instruction", "system_instructions", "instructions", "developer", "preamble"})
USER_KEYS = frozenset({"prompt", "input", "query", "text", "question", "message", "user", "content", "contents"})
MESSAGE_KEYS = frozenset({"messages", "history", "chat_history", "conversation"})
CONTEXT_OPERATIONS = frozenset({"vector_query", "http_request", "db_read", "file_read", "mcp_client", "secret_read", "queue"})
MODEL_OPERATIONS = frozenset({"llm_call", "agent_run"})
_SYMBOL_ROLE = re.compile(r"(System|Developer|Human|User|Assistant|AI|Tool|Function)(?=Message|Prompt|Content|Input|Param)")
SEGMENTS = ("system", "user", "assistant", "tool_result", "messages", "input")


def role_from_word(word: str) -> str:
    return ROLE_WORDS.get(word.strip().strip("'\"`").casefold(), "")


def role_from_symbol(symbol: str) -> str:
    """The role a message constructor names: `SystemMessage` -> system, `ChatCompletionToolMessageParam` -> tool_result."""
    m = _SYMBOL_ROLE.search(symbol.rsplit(".", 1)[-1])
    return ROLE_WORDS.get(m.group(1).casefold(), "") if m else ""


def argument_segment(keyword: str | None) -> str:
    k = (keyword or "").casefold().replace("-", "_")
    if k in SYSTEM_KEYS:
        return "system"
    if k in MESSAGE_KEYS:
        return "messages"
    if k in USER_KEYS:
        return "user"
    return ""


def segment_of(role: str, keyword: str | None) -> tuple[str, str]:
    """(segment, basis): where content lands, from the role beside it, else the argument's name."""
    if role:
        return role, "role written beside it"
    by_name = argument_segment(keyword)
    if by_name:
        return by_name, f"argument {keyword}"
    return "input", "no role or argument name"


def content_kind(origin_kind: str, origin_detail: str) -> str:
    """What the content is, from where it came from."""
    if origin_kind == "tool_result":
        return "tool_result"
    if origin_kind == "operation":
        op = origin_detail.split("|")[0]
        return "context" if op in CONTEXT_OPERATIONS else "model_output" if op in MODEL_OPERATIONS else "context"
    return {"text": "text", "parameter": "parameter"}.get(origin_kind, "value")
