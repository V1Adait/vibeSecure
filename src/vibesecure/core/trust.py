"""The trust gate: a claim survives only if its input comes from a source an attacker or a model can control.

For each claim the reader names the source of the input with a quoted line. The engine
1. checks the quote is really in the code shown (a source nobody can find is not a source);
2. drops the claim when the source is trusted: command-line arguments, the operator's own config,
   environment variables set by the runner, the tool's own constants and templates;
3. looks the source up in the repo map (the Source nodes and `passes_untrusted_to` edges computed inside
   the selected slices) and records whether the map agrees. A source the map cannot place is kept and
   marked "unconfirmed", never silently trusted.
Every decision carries its reason; nothing is dropped without one.
"""

from dataclasses import dataclass

TRUSTED = {
    "command_line_argument": "command-line arguments are chosen by the person running the program",
    "operator_config": "the operator's own configuration is not attacker input",
    "runner_environment": "environment variables are set by whoever runs the program",
    "own_constant": "the program's own constants and templates are not attacker input",
}
UNTRUSTED = frozenset({"network_response", "model_output", "tool_result", "repo_file", "client_request"})
# Reader kind -> kinds of Source node the map can hold for it (l1/conventions/sources.yaml and harness/flows.py).
MAP_KINDS = {
    "network_response": {"web_content", "mcp_response", "retrieved_documents"},
    "model_output": {"model_output"},
    "tool_result": {"tool_result", "mcp_response"},
    "repo_file": {"file_content", "stored_data"},
    "client_request": {"request", "queue_message", "browser_client", "tool_input"},
}


@dataclass(frozen=True)
class GateDecision:
    keep: bool
    reason: str
    map_check: str  # confirmed | not_in_map | unconfirmed | n/a
    source_kind: str


def norm(text: str) -> str:
    return " ".join(text.split())


def gate(source_kind: str, source_quote: str, code_text: str, map_kinds: set[str]) -> GateDecision:
    """`code_text` is the slice's code with line-number prefixes removed; `map_kinds` the kinds of Source the map
    found reaching risky calls in this function and the functions on its path."""
    quote = norm(source_quote)
    if not quote or quote not in norm(code_text):
        return GateDecision(False, "the quoted source line is not in the code shown", "n/a", source_kind)
    if source_kind in TRUSTED:
        return GateDecision(False, f"trusted source ({source_kind}): {TRUSTED[source_kind]}; quoted: {quote[:100]}", "n/a", source_kind)
    if source_kind in UNTRUSTED:
        if map_kinds & MAP_KINDS[source_kind]:
            return GateDecision(True, f"untrusted source ({source_kind}); the map has a matching source", "confirmed", source_kind)
        return GateDecision(True, f"untrusted source ({source_kind}); the map found no matching source in the slice", "not_in_map", source_kind)
    # caller_argument / unknown: the reader cannot place it. The map may know better.
    untrusted_in_map = map_kinds & {k for kinds in MAP_KINDS.values() for k in kinds}
    if untrusted_in_map:
        return GateDecision(True, f"source not placed by the reader ({source_kind}); the map shows untrusted input here ({', '.join(sorted(untrusted_in_map))})", "confirmed", source_kind)
    return GateDecision(True, f"source not placed ({source_kind}) and the map shows none: kept, unconfirmed", "unconfirmed", source_kind)
