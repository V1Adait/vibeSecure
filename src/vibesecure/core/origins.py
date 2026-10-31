"""The trust gate's caller analysis: where does a function's parameter really come from?

Used for claims whose source the reader could not place (`caller_argument`, `unknown`). The function's parameters are traced up
through its callers (ContentTracer.parameter_origins, the same tracer the flows use), keeping only origins that sit within
MAX_CALLER_HOPS calls of the function. Each origin is classified:
  trusted    command-line argument, operator config, runner environment variable, the program's own constant
  untrusted  network response, model output, tool result, client request, tool input, content of a file read
  public     a parameter of a function nothing in the repo calls and that is no entry point: "depends on the caller"
  unknown    anything else
Decision: any untrusted origin -> keep; every classified origin trusted -> drop with the reason; only public -> keep, "depends on
the caller"; nothing classifiable -> keep, unconfirmed.
"""

import re
from dataclasses import dataclass

from vibesecure.core.lite import LiteMap
from vibesecure.core.select import reverse_distances
from vibesecure.core.trust import GateDecision
from vibesecure.l1.harness.content import ContentTracer, Origin

MAX_CALLER_HOPS = 4
# Command-line frameworks whose decorated or registered functions are command-line entry points (their parameters are the
# command line). argparse needs no entry here: parse_args() and the functions that call it are read from the code.
# Data, not a gate on detection: a framework not listed is only treated as "registered by a library" (unknown caller).
CLI_FRAMEWORKS = ("click", "typer", "fire", "docopt", "cleo", "cyclopts", "clize", "argh", "commander", "yargs", "oclif", "cac", "meow", "clipanion")
_ENV = re.compile(r"os\.environ|getenv|process\.env|\bsettings\b|environ\[", re.I)
_ARGV = re.compile(r"sys\.argv|parse_args|parse_known_args|\bargs\.\w+|\bargv\b|process\.argv", re.I)
_UNTRUSTED_OPS = {
    "http_request": "network response", "mcp_client": "tool result (MCP)", "vector_query": "retrieved document", "llm_call": "model output",
    "agent_run": "model output", "file_read": "file content",
}  # fmt: skip
_TRUSTED_OPS = {"secret_read": "runner environment (secret read)"}


@dataclass(frozen=True)
class Classified:
    cls: str  # trusted | untrusted | public | unknown
    label: str


class CallerGate:
    def __init__(self, lite: LiteMap, tracer: ContentTracer | None, callers: dict[str, set[str]]) -> None:
        self.lite, self.tracer, self.callers = lite, tracer, callers
        self.handlers = {ep.handler_id or f"{ep.file}::{ep.handler}" for ep in lite.endpoints}
        self.launch: dict[str, list[tuple[str, str]]] = {}
        for p in lite.launch_points:
            self.launch.setdefault(p.function, []).append((p.kind, p.via))
        self.cli_files = set(lite.cli_inputs.parsers)

    def classify(self, o: Origin) -> Classified:
        if o.kind == "text":
            return Classified("trusted", "the program's own constant or template")
        if o.kind == "tool_result":
            return Classified("untrusted", "tool result")
        if o.kind == "operation":
            op = o.detail.split("|")[0]
            if op in _UNTRUSTED_OPS:
                return Classified("untrusted", _UNTRUSTED_OPS[op])
            if op in _TRUSTED_OPS:
                return Classified("trusted", _TRUSTED_OPS[op])
            return Classified("unknown", f"result of a {op} call")
        if o.kind == "parameter":
            func = o.detail.rpartition(":")[0]
            if func in self.handlers:
                return Classified("untrusted", "client request (a route handler's parameter)")
            if func in self.lite.tool_functions:
                return Classified("untrusted", "tool input chosen by a model")
            for kind, via in self.launch.get(func, []):
                if kind in ("console_script", "main_guard", "module_main", "bin"):
                    return Classified("trusted", f"command-line entry point ({kind})")
                if kind in ("registered", "callback"):
                    if any(f in via.lower() for f in CLI_FRAMEWORKS):
                        return Classified("trusted", f"command-line entry point ({via})")
                    return Classified("unknown", f"called by a library ({via})")
            return Classified("public", "parameter of a function nothing in the repo calls")
        text = o.detail
        if _ENV.search(text):
            return Classified("trusted", "environment variable or settings read")
        if _ARGV.search(text) or o.file in self.cli_files and "args" in text:
            return Classified("trusted", "command-line arguments (argparse or argv)")
        return Classified("unknown", f"{o.kind}: {text[:60]}")

    def decide(self, function_id: str, source_quote: str, base: GateDecision) -> GateDecision:
        """Replace an 'unconfirmed' decision by what the callers show."""
        cg = self.lite.code_graph
        defn = cg.definitions.get(function_id) if cg is not None else None
        if defn is None or self.tracer is None:
            return base
        names = [p.name for p in defn.params if p.name not in ("self", "cls")]
        wanted = [n for n in names if re.search(rf"\b{re.escape(n)}\b", source_quote)] or names
        if not wanted:
            return base
        within = reverse_distances(self.callers, {function_id}, MAX_CALLER_HOPS)  # functions up to 4 calls above this one (and itself)
        origins: set[Origin] = set()
        for n in wanted:
            origins |= self.tracer.parameter_origins(defn, n)
        seen: list[Classified] = []
        for o in sorted(origins, key=lambda o: (o.file, o.start_byte, o.detail)):
            if o.scope not in within:
                continue  # farther than MAX_CALLER_HOPS above the function: not counted
            if o.kind == "parameter" and o.detail.rpartition(":")[0] == function_id:
                seen.append(Classified("public", "no caller in the repo passes this parameter"))
                continue
            seen.append(self.classify(o))
        kind = base.source_kind
        by = {c.cls: c for c in reversed(seen)}
        if "untrusted" in by:
            return GateDecision(True, f"{kind}: callers pass untrusted data ({by['untrusted'].label})", "callers_untrusted", kind)
        if seen and all(c.cls == "trusted" for c in seen):
            return GateDecision(False, f"{kind}: every caller within {MAX_CALLER_HOPS} calls passes trusted data ({by['trusted'].label})", "callers_trusted", kind)
        if "public" in by and "unknown" not in by and "trusted" not in by:
            return GateDecision(True, f"{kind}: depends on the caller (public function; {by['public'].label})", "depends_on_caller", kind)
        return GateDecision(True, base.reason, "unconfirmed", kind)
