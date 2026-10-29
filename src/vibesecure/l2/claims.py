"""Engine `claim_vs_enforcement`: a rule the prompt states, and what in the code enforces it.

A system prompt that says "never delete files" or "always confirm before sending email" is a
request to the model, not a control. If a tool can delete files and nothing in code stops it, the
rule holds only as long as the model obeys, and an attacker's text in the same context is trying to
make it not. This engine finds the statements and asks, for each, what the code does.

**Claims.** Sentences in the text the repo wrote into a prompt (a literal in the code, or a prompt
file). A sentence is a claim of a kind when it names the thing and carries a cue: a prohibition
("never", "must not", "do not"; a weaker "avoid", "should not") for `write`, `execute`, `network`
and `own_data`, or a request for a person's approval for `confirm`. The words, the operations each
kind is about and its severity are the playbook's `params`, so a team can extend them without
changing code. English only, for now; a claim in another language is simply not found.

**Enforcement**, from facts earlier stages put on the graph, per model call that was given the prompt:

- `write`, `execute`, `network`: a tool of that call (or a sink its output reaches) can do the
  thing, and nothing approves the tool. A tool behind an approval step is enforced by the approval.
- `confirm`: the prompt asks for confirmation, but a tool that can do the dangerous thing runs
  without an approval step in code.
- `own_data`: the prompt says to stay within the user's own data, but a store a tool reaches is not
  filtered by anything that stands for the user (the tenancy facts).

No tool that can do the thing means no finding: the rule holds by construction. A sentence that
only restricts something with a qualifier ("unless", "except", "only if") or a weak cue is read by
the judge; so is anything that depends on how the words map to an operation, since "delete" and
"insert" are both a database write here. A shell or code execution row is definite. Nothing is
sent to a model by this engine.
"""

import re
from pathlib import Path
from typing import Any, cast

from pydantic import JsonValue

from vibesecure.graph.store import GraphStore
from vibesecure.l1.callargs import _TOKEN_SHAPE
from vibesecure.l2.candidates import Candidate, CandidateRun
from vibesecure.schema.catalogue import CheckSpec
from vibesecure.schema.finding import Severity
from vibesecure.schema.graph import Node, NodeType

MAX_TEXT = 6000
MAX_SENTENCE = 160
QUALIFIERS = re.compile(r"(?i)\b(unless|except|only if|only when|apart from|other than|without)\b")
IDENTITY_STATUSES = ("identity_filtered",)  # a user column that is only mentioned (an insert's owner column) does not limit what is read
STORE_OPS = frozenset({"db_read", "db_write", "vector_query", "vector_write", "file_read", "file_write"})


def _list(value: object) -> list[str]:
    return [str(v) for v in value] if isinstance(value, list) else []


def _tenancy_status(node: Node) -> str:
    tenancy = node.attrs.get("tenancy")
    return str(tenancy.get("status", "unreadable")) if isinstance(tenancy, dict) else "unreadable"


def _sentences(text: str) -> list[str]:
    parts = re.split(r"(?<=[.!?])\s+|\n+|\s+[-•*]\s+", text)
    return [" ".join(p.split()) for p in parts if 8 <= len(p.strip()) <= 600]


def _quote(sentence: str) -> str:
    """The sentence for a message: capped, and a long run of key-like characters is not repeated."""
    words = ["<redacted>" if _TOKEN_SHAPE.match(w.strip("\"'.,;:()")) else w for w in sentence.split()]
    text = " ".join(words)
    return text if len(text) <= MAX_SENTENCE else text[: MAX_SENTENCE - 1] + "…"


def _matches(patterns: list[str], low: str) -> bool:
    return any(re.search(rf"\b{p}", low) for p in patterns)


class _Claim:
    def __init__(self, kind: str, sentence: str, strong: bool, qualified: bool, prompt: str, capabilities: set[str]) -> None:
        self.kind, self.sentence, self.strong, self.qualified, self.prompt, self.capabilities = kind, sentence, strong, qualified, prompt, capabilities


def find_claims(text: str, prompt_id: str, params: dict[str, JsonValue]) -> list[_Claim]:
    strong_cues, weak_cues = _list(params.get("strong_cues")), _list(params.get("weak_cues"))
    kinds = params.get("claims")
    spec_by_kind: dict[str, dict[str, JsonValue]] = {k: v for k, v in kinds.items() if isinstance(v, dict)} if isinstance(kinds, dict) else {}
    out: list[_Claim] = []
    for sentence in _sentences(text):
        low = sentence.lower()
        strong, weak = _matches(strong_cues, low), _matches(weak_cues, low)
        for kind, spec in spec_by_kind.items():
            words = _list(spec.get("words"))
            if not _matches(words, low):
                continue
            if kind == "confirm":
                caps = {c for k2, s2 in spec_by_kind.items() if k2 != "confirm" and _matches(_list(s2.get("words")), low) for c in _list(s2.get("capabilities"))}
                out.append(_Claim(kind, sentence, True, False, prompt_id, caps or set(_list(spec.get("capabilities")))))
            elif strong or weak:
                out.append(_Claim(kind, sentence, strong, bool(QUALIFIERS.search(low)), prompt_id, set(_list(spec.get("capabilities")))))
    return out


def unmatched_restrictions(text: str, params: dict[str, JsonValue]) -> list[str]:
    """Sentences that read like a restriction (a strong cue) but name nothing the playbook knows how to map to an
    operation. They may be a rule in other words, in another language, or about something no tool can do: the
    engine cannot tell which, so it counts them instead of silently dropping them."""
    strong_cues = _list(params.get("strong_cues"))
    kinds = params.get("claims")
    words = [w for v in (kinds.values() if isinstance(kinds, dict) else ()) if isinstance(v, dict) for w in _list(v.get("words"))]
    return [s for s in _sentences(text) if _matches(strong_cues, s.lower()) and not _matches(words, s.lower())]


def _prompt_text(node: Node, root: Path) -> str:
    """The prompt as the repo wrote it: the stored excerpt is capped, so read the string from the file."""
    text = str(node.attrs.get("excerpt") or "")
    span = node.evidence.span
    if span is not None and span.start_byte is not None and span.end_byte is not None and span.end_byte > span.start_byte:
        try:
            data = (root / node.evidence.file).read_bytes()[span.start_byte : span.end_byte]
        except OSError:
            data = b""
        if data:
            text = data.decode("utf-8", errors="replace")[:MAX_TEXT]
    return text


def run_claims(store: GraphStore, root: Path, spec: CheckSpec) -> CandidateRun:
    out = CandidateRun()
    nodes = {n.id: n for n in store.nodes()}
    kinds = spec.params.get("claims")
    claim_specs: dict[str, dict[str, JsonValue]] = {k: v for k, v in kinds.items() if isinstance(v, dict)} if isinstance(kinds, dict) else {}
    calls_seen, prompts_read, claims_found = 0, set(), 0
    unmatched: dict[str, str] = {}  # sentence -> prompt id, for restrictions no claim kind covers
    for call in sorted((n for n in nodes.values() if isinstance(n.attrs.get("harness"), dict) and n.attrs.get("operation") in ("llm_call", "agent_run")), key=lambda n: n.id):
        calls_seen += 1
        h = cast(dict[str, Any], call.attrs["harness"])
        prompt_ids = sorted({str(s.get("from")) for seg in h.get("segments", []) if isinstance(seg, dict) for s in seg.get("sources", []) if isinstance(s, dict) and s.get("content") == "text"})
        claims = []
        for pid in prompt_ids:
            pn = nodes.get(pid)
            if pn is None or pn.type != NodeType.PROMPT:
                continue
            text = _prompt_text(pn, root)
            if pid not in prompts_read:
                prompts_read.add(pid)
                unmatched.update({s: pid for s in unmatched_restrictions(text, spec.params)})
            claims += find_claims(text, pid, spec.params)
        claims_found += len(claims)
        if not claims:
            continue
        tools = [nodes[str(t["id"])] for t in h.get("tools", []) if isinstance(t, dict) and str(t.get("id")) in nodes]
        sinks = {str(r.get("operation")): str(r.get("to")) for r in (h.get("output", {}) or {}).get("reaches", []) if isinstance(r, dict)}
        seen: set[str] = set()
        for claim in claims:
            if claim.kind in seen:
                continue
            can: list[tuple[Node | None, str]] = []  # (tool or None for an output sink, what it can do)
            if claim.kind == "own_data":
                for t in tools:
                    leaks = [op for op in _list(t.attrs.get("reaches")) if (n := nodes.get(op)) is not None and n.attrs.get("operation") in STORE_OPS and _tenancy_status(n) not in IDENTITY_STATUSES]
                    if leaks:
                        can.append((t, f"reach stores nothing filters by user ({leaks[0].split('::')[-1]})"))
            else:
                for t in tools:
                    hit = sorted(set(_list(t.attrs.get("capabilities"))) & claim.capabilities)
                    if hit and not t.attrs.get("needs_approval"):  # a tool behind an approval step is enforced by the approval
                        can.append((t, f"run {', '.join(hit)}"))
                for operation in sorted(set(sinks) & claim.capabilities):
                    can.append((None, f"have its answer passed to {operation}"))
            if not can:
                continue
            seen.add(claim.kind)
            kind_spec = claim_specs.get(claim.kind, {})
            severity = Severity(str(kind_spec.get("severity", "high")))
            names = [t.name for t, _ in can if t is not None] or ["the model's output"]
            meaning = str(kind_spec.get("meaning", claim.kind))
            verb = "asks for approval before" if claim.kind == "confirm" else "forbids" if claim.kind != "own_data" else "limits the model to"
            detail = (f'the prompt says "{_quote(claim.sentence)}" ({verb} {meaning}), but {", ".join(names[:3])} can {can[0][1]}'
                      + (" without an approval step in code" if claim.kind == "confirm" else " and nothing in the code stops it"))
            definite = claim.strong and not claim.qualified and bool(kind_spec.get("definite", False))
            extra: dict[str, JsonValue] = {
                "engine": "claim_vs_enforcement", "claim": claim.kind, "sentence": _quote(claim.sentence), "cue": "strong" if claim.strong else "weak",
                "qualified": claim.qualified, "prompt": claim.prompt, "tools": [*[t.id for t, _ in can if t is not None][:5]], "enforced_by": [],
            }  # fmt: skip
            out.candidates.append(Candidate(
                spec, call.id, (claim.prompt, *sorted(t.id for t, _ in can if t is not None)[:3]), detail, severity,
                0.75 if definite else 0.55 if claim.strong else 0.45, judge=not definite, extra=extra,
            ))  # fmt: skip
    out.coverage = (f"{calls_seen} model call(s), {len(prompts_read)} prompt(s) read, {claims_found} rule(s) found in them"
                    + (f"; {len(unmatched)} restriction-like sentence(s) matched no known kind of rule (e.g. \"{_quote(next(iter(unmatched)))}\")" if unmatched else "")
                    + "; English only")  # fmt: skip
    return out


__all__ = ["find_claims", "run_claims", "unmatched_restrictions"]
