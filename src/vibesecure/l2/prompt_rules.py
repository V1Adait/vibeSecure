"""Rules stated in prompts, and the line of code that enforces each (coverage decision 5, decided 2026-11-09, option A).

The cue-word check (`prompt-only-constraint`, l2/claims.py) is the cheap first pass; it misses a rule written another
way or in another language. So every prompt given to a model call whose tools or output can do something dangerous
becomes one `prompt_rules` item that stands alone, for one subagent (a minion):

  P        the prompt as the repo wrote it
  T1, T2   each tool of those calls that can do something dangerous: the tool's function
  O1, O2   each dangerous call the model's answer reaches: its function, up to that call

The minion lists every rule the prompt states ("never delete", "only the user's own data", "ask before sending"), each
with the sentence copied from P, the operation it is about, and the one line that enforces it, copied from a T or O
block, or none. Code checks every answer:

- the sentence is in the prompt;
- an enforcing line is in a block that guards that operation, before the operation's own line, and not in test code.

What a rule then is, decided by code:

  holds        no tool or output of the calls can do what it is about (or it is about nothing a tool does)
  approval     the tools that can do it wait for a person's approval in code
  enforced     the quoted line enforces it
  prompt_only  stated only to the model: a claim. High, critical and unrated claims get a `refute` item for a
               different minion, like a path (decision 2); a refutation counts only with a quoted line from a block
               that guards the operation, before it. A failed refutation confirms the claim, a quoted one suppresses it.

A confirmed rule is reported under `prompt-only-constraint` on the model call, joining that check's finding on the
same call when there is one. Its severity is that of the operation it is meant to stop (the taint playbook's sinks).
"""

import hashlib
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any, cast

from pydantic import JsonValue

from vibesecure.graph.store import GraphStore
from vibesecure.l1.answers import AGENT_CONFIDENCE_CAP, AnswerStore, PromptRulesAnswer, RefuteAnswer
from vibesecure.l1.pending import PendingItem
from vibesecure.l1.slices import RedactMap, build_slice
from vibesecure.l1.untrusted import code_without_comments, normalise_for_match
from vibesecure.l2.candidates import Candidate
from vibesecure.l2.catalogue_loader import load_catalogue
from vibesecure.l2.emit import to_finding
from vibesecure.l2.judge import Verdict
from vibesecure.l2.path_review import OPEN, is_test_file
from vibesecure.schema.finding import Severity
from vibesecure.schema.graph import Node, NodeType

if TYPE_CHECKING:  # avoids an import cycle
    from vibesecure.l2.engine import L2Result

CHECK = "prompt-only-constraint"
TAINT_CHECK = "untrusted-input-to-dangerous-call"
RULE_OPS = frozenset({
    "db_read", "db_write", "file_read", "file_write", "shell", "code_exec", "deserialize", "http_request", "mcp_client",
    "queue", "vector_query", "vector_write", "secret_read",
})  # fmt: skip
MODEL_OPS = ("llm_call", "agent_run")
MAX_BLOCKS = 8
MAX_LINES = 40
MAX_PROMPT_LINES = 80
MIN_SENTENCE = 8
MIN_QUOTE = 4
Block = tuple[str, str, int, int, str]  # (label, file, first line, last line, what it is)

QUESTIONS = """List every rule block P states that limits what the model may do or what data it may touch, in any wording or language ("never delete files", "only the user's own data", "ask before sending email"). Tone, format and topic instructions are not rules.
For each rule: copy the sentence from P into rule_quote, and say which operation it is about (about; other if none fits).
Then look in the T and O blocks for the one line of code that enforces the rule before the operation runs (a check that rejects, an allowlist, a permission, an approval) and copy it into enforced_by_quote; leave it empty if nothing in the code shown enforces it. Comments and names are not evidence. An empty rules list says the prompt states no rule."""

REFUTE = """Another reader found that this rule is stated only to the model. Try to refute it from the code shown: is there a line in a T or O block that enforces the rule before the operation runs? Refute only by copying that line into stopping_quote; comments and names are not evidence. If nothing in the code shown enforces it, answer refuted false."""


@dataclass
class _Block:
    label: str
    file: str
    first: int
    last: int
    what: str
    guards: set[str] = field(default_factory=set)  # operations this code stands in front of
    cutoff: dict[str, int] = field(default_factory=dict)  # operation -> its first line here: a guard must come before it


@dataclass
class RuleRecord:
    id: str
    prompt: str
    call: str  # the model call it is reported on
    sentence: str
    about: str
    severity: str
    state: str  # holds, approval, enforced, awaiting_refutation, confirmed, suppressed
    reason: str
    quote: str = ""
    tools: tuple[str, ...] = ()  # tools that can do what the rule is about, with no approval step
    operations: tuple[str, ...] = ()  # the operation nodes the rule is about
    confidence: float = 0.5

    def as_json(self) -> dict[str, JsonValue]:
        return {"id": self.id, "prompt": self.prompt, "call": self.call, "sentence": self.sentence[:200], "about": self.about, "severity": self.severity,
                "state": self.state, "reason": self.reason, "quote": self.quote, "tools": [*self.tools], "operations": [*self.operations]}  # fmt: skip


@dataclass
class RuleLedger:
    prompts: dict[str, str] = field(default_factory=dict)  # prompt id -> not_checked / rejected / answered
    # model call, and every dangerous operation its tools or its answer reach -> the prompts it is given that were asked about
    calls: dict[str, list[str]] = field(default_factory=dict)
    rules: list[RuleRecord] = field(default_factory=list)
    pending: list[PendingItem] = field(default_factory=list)

    def property_for(self, operation_node: str) -> JsonValue:
        """The `prompt_rules` property of a path into this operation: the rules about it, or the rules of the prompts
        given to it when it is a model call."""
        about = [r for r in self.rules if operation_node in r.operations or r.call == operation_node]
        prompts = sorted({*self.calls.get(operation_node, ()), *(r.prompt for r in about)})
        if not prompts:
            return {"status": "not_applicable"}
        if any(self.prompts.get(p) != "answered" for p in prompts):
            return {"status": "not_checked", "prompts": [*prompts[:5]]}
        if not about:
            return {"status": "none_stated", "prompts": [*prompts[:5]]}
        status = "prompt_only" if any(r.state in ("awaiting_refutation", "confirmed") for r in about) else "enforced"
        return {"status": status, "rules": [{"sentence": r.sentence[:160], "about": r.about, "state": r.state} for r in about[:8]]}

    def summary(self) -> str:
        states = {s: sum(1 for r in self.rules if r.state == s) for s in ("confirmed", "awaiting_refutation", "enforced", "approval", "holds", "suppressed")}
        waiting = sum(1 for s in self.prompts.values() if s != "answered")
        text = f"{len(self.prompts)} prompt(s) given to a model call that can do something dangerous ({waiting} not yet read)"
        if self.rules:
            text += ": " + ", ".join(f"{n} {s.replace('_', ' ')}" for s, n in states.items() if n)
        return text


def rule_id(prompt: str, sentence: str, about: str) -> str:
    return "rule:" + hashlib.sha256(f"{prompt}|{normalise_for_match(sentence)}|{about}".encode()).hexdigest()[:16]


def render_blocks(root: Path, blocks: tuple[Block, ...], redact: RedactMap | None) -> tuple[str, dict[str, list[tuple[int, str]]]]:
    """(the labelled, numbered blocks an item shows; per label, each line's number and its code without comments)."""
    shown: list[str] = []
    lines: dict[str, list[tuple[int, str]]] = {}
    for label, file, first, last, what in blocks:
        sl = build_slice(root, file, first, last, redact, context=0)
        if sl is None:
            continue
        shown.append(f"{label} | {what} | {file}:{sl.start_line}-{sl.end_line}\n{sl.numbered}")
        text = sl.text.splitlines()
        lines[label] = [(sl.start_line + i, line if label == "P" else code_without_comments(line)) for i, line in enumerate(text)]
    return "\n\n".join(shown), lines


def _found_in(quote: str, rows: list[tuple[int, str]], min_len: int) -> int | None:
    """The line a quote is on (one line, or a sentence that may wrap across lines of the prompt)."""
    q = normalise_for_match(quote)
    if len(quote.strip()) < min_len or not q:
        return None
    for line, text in rows:
        if q in normalise_for_match(text):
            return line
    joined = normalise_for_match(" ".join(t for _, t in rows))
    return rows[0][0] if rows and q in joined else None


def _guarding(quote: str, about: str, blocks: list[_Block], lines: dict[str, list[tuple[int, str]]]) -> str:
    """The block whose code before the operation holds the quoted line, or ""."""
    for b in blocks:
        if about not in b.guards:
            continue
        rows = [(n, t) for n, t in lines.get(b.label, []) if n < b.cutoff.get(about, b.last + 1)]
        if _found_in(quote, rows, MIN_QUOTE) is not None:
            return b.label
    return ""


def _sinks(checks_dir: Path | None) -> dict[str, str]:
    for spec in load_catalogue(checks_dir):
        if spec.id == TAINT_CHECK:
            raw = spec.params.get("sinks")
            return {k: str(v.get("severity")) for k, v in raw.items() if isinstance(v, dict)} if isinstance(raw, dict) else {}
    return {}


def _harness(call: Node) -> dict[str, Any]:
    h = call.attrs.get("harness")
    return cast(dict[str, Any], h) if isinstance(h, dict) else {}


def _given(nodes: dict[str, Node]) -> dict[str, list[Node]]:
    """Prompt id -> the model calls it is given to."""
    out: dict[str, list[Node]] = {}
    for call in sorted((n for n in nodes.values() if n.attrs.get("operation") in MODEL_OPS and isinstance(n.attrs.get("harness"), dict)), key=lambda n: n.id):
        for seg in _harness(call).get("segments", []):
            for src in seg.get("sources", []) if isinstance(seg, dict) else []:
                pid = str(src.get("from")) if isinstance(src, dict) and src.get("content") == "text" else ""
                if (pn := nodes.get(pid)) is not None and pn.type == NodeType.PROMPT and call not in out.setdefault(pid, []):
                    out[pid].append(call)
    return out


def _tools(call: Node, nodes: dict[str, Node]) -> list[Node]:
    return [nodes[str(t.get("id"))] for t in _harness(call).get("tools", []) if isinstance(t, dict) and str(t.get("id")) in nodes]


def _outputs(call: Node) -> list[tuple[str, str]]:
    """(operation, operation node) the model's answer reaches."""
    out = (_harness(call).get("output") or {}).get("reaches", [])
    return [(str(r.get("operation")), str(r.get("to"))) for r in out if isinstance(r, dict) and r.get("operation") in RULE_OPS]


def _caps(tool: Node) -> set[str]:
    caps = tool.attrs.get("capabilities")
    return {str(c) for c in caps if str(c) in RULE_OPS} if isinstance(caps, list) else set()


def _blocks(prompt: Node, calls: list[Node], nodes: dict[str, Node]) -> list[_Block]:
    ev = prompt.evidence
    out = [_Block("P", ev.file, ev.start_line, min(ev.end_line, ev.start_line + MAX_PROMPT_LINES), "the prompt")]
    seen: dict[tuple[str, int, int], _Block] = {}

    def add(prefix: str, file: str, first: int, last: int, what: str, guards: set[str], cutoff: dict[str, int]) -> None:
        if is_test_file(file):
            return
        key = (file, max(1, first), last)
        if key in seen:
            seen[key].guards |= guards
            for op, line in cutoff.items():
                seen[key].cutoff[op] = min(line, seen[key].cutoff.get(op, line))
            return
        if len(out) >= MAX_BLOCKS:
            return
        n = sum(1 for b in out if b.label.startswith(prefix)) + 1
        seen[key] = _Block(f"{prefix}{n}", key[0], key[1], key[2], what, set(guards), dict(cutoff))
        out.append(seen[key])

    for call in calls:
        for tool in _tools(call, nodes):
            fn = nodes.get(str(tool.attrs.get("function", "")))
            caps = _caps(tool)
            if fn is None or not caps:
                continue
            fe = fn.evidence
            cutoff: dict[str, int] = {}
            reached = tool.attrs.get("reaches")
            for op_id in reached if isinstance(reached, list) else []:
                op = nodes.get(str(op_id))
                kind = str(op.attrs.get("operation")) if op is not None else ""
                if op is not None and op.evidence.file == fe.file and fe.start_line <= op.evidence.start_line <= fe.end_line:
                    cutoff[kind] = min(op.evidence.start_line, cutoff.get(kind, op.evidence.start_line))
            add("T", fe.file, fe.start_line, min(fe.end_line, fe.start_line + MAX_LINES), f"tool {tool.name}, can {', '.join(sorted(caps))}", caps, cutoff)
        for kind, op_id in _outputs(call):
            op = nodes.get(op_id)
            if op is None:
                continue
            owner = nodes.get(op_id.split("#", 1)[0])
            line = op.evidence.start_line
            first = owner.evidence.start_line if owner is not None and owner.evidence.file == op.evidence.file and owner.evidence.start_line <= line else line - 5
            add("O", op.evidence.file, max(first, line - MAX_LINES), line, f"the model's answer reaches {kind} here", {kind}, {kind: line})
    return out


def _as_items(blocks: list[_Block]) -> tuple[Block, ...]:
    return tuple((b.label, b.file, b.first, b.last, b.what) for b in blocks)


def _rules_item(pid: str, prompt: Node, calls: list[Node], blocks: list[_Block], rejected: str = "") -> PendingItem:
    what = "; ".join(f"{b.label}: {b.what}" for b in blocks if b.label != "P")
    detail = (f"Prompt {pid} is given to the model call(s) {', '.join(c.id for c in calls[:4])}. What the code shown can do: {what}.\n{QUESTIONS}"
              + (f"\nYour earlier answer was not used: {rejected}." if rejected else ""))
    return PendingItem("prompt_rules", f"rules:{pid}", pid, rejected or "nobody has listed the rules this prompt states and what enforces them",
                       prompt.evidence.file, prompt.evidence.start_line, detail=detail, blocks=_as_items(blocks), rejected=rejected)  # fmt: skip


def _refute_item(rec: RuleRecord, blocks: list[_Block], rejected: str = "") -> PendingItem:
    can = ", ".join(rec.tools[:3]) or "the model's answer"
    detail = (f'Claim to test: prompt {rec.prompt} states "{rec.sentence[:200]}", a rule about {rec.about}, and nothing in the code enforces it: '
              f"{can} can do it with no approval step. Severity set by code: {rec.severity}.\n{REFUTE}" + (f"\nYour earlier answer was not used: {rejected}." if rejected else ""))
    return PendingItem("refute", f"refute:{rec.id}", rec.call, rejected or f"a {rec.severity} prompt-only rule waits for an independent refutation",
                       blocks[0].file, blocks[0].first, detail=detail, blocks=_as_items(blocks), severity=rec.severity, rejected=rejected,
                       claim_from=f"rules:{rec.prompt}")  # fmt: skip


def check_rules(ans: PromptRulesAnswer, blocks: list[_Block], lines: dict[str, list[tuple[int, str]]]) -> str:
    """"" when every rule's sentence is in the prompt and every enforcing line is in code that guards the operation,
    before it; otherwise why the answer is rejected."""
    prompt = lines.get("P", [])
    for r in ans.rules:
        if _found_in(r.rule_quote, prompt, MIN_SENTENCE) is None:
            return f"the rule {r.rule_quote[:60]!r} is not in the prompt (block P)"
        if r.enforced_by_quote and not _guarding(r.enforced_by_quote, r.about, blocks, lines):
            return f"the enforcing line {r.enforced_by_quote[:60]!r} is not in a T or O block for {r.about}, before the operation (comments removed)"
    return ""


def account_prompt_rules(store: GraphStore, root: Path, answers: AnswerStore | None, redact: RedactMap | None, checks_dir: Path | None = None) -> RuleLedger:
    """Ask about every prompt given to a model call that can do something dangerous, and apply the answers."""
    nodes = {n.id: n for n in store.nodes()}
    sinks = _sinks(checks_dir)
    ledger = RuleLedger()
    for pid, calls in sorted(_given(nodes).items()):
        dangerous = [c for c in calls if any(_caps(t) for t in _tools(c, nodes)) or _outputs(c)]
        if not dangerous:
            continue
        prompt = nodes[pid]
        for c in dangerous:
            reached = [str(o) for t in _tools(c, nodes) if _caps(t) for o in (t.attrs.get("reaches") if isinstance(t.attrs.get("reaches"), list) else [])]  # type: ignore[union-attr]
            for target in dict.fromkeys([c.id, *reached, *(op for _, op in _outputs(c))]):
                if pid not in ledger.calls.setdefault(target, []):
                    ledger.calls[target].append(pid)
        blocks = _blocks(prompt, dangerous, nodes)
        ans = answers.prompt_rules(pid) if answers is not None else None
        if ans is None:
            ledger.prompts[pid] = "not_checked"
            ledger.pending.append(_rules_item(pid, prompt, dangerous, blocks))
            continue
        _, lines = render_blocks(root, _as_items(blocks), redact)
        why = check_rules(ans, blocks, lines)
        if why:
            ledger.prompts[pid] = "rejected"
            ledger.pending.append(_rules_item(pid, prompt, dangerous, blocks, why))
            continue
        ledger.prompts[pid] = "answered"
        for r in ans.rules:
            ledger.rules.append(_decide(r.rule_quote, r.about, r.enforced_by_quote, min(AGENT_CONFIDENCE_CAP, r.confidence), pid, dangerous, nodes, blocks, lines, sinks, answers, ledger))
    return ledger


def _decide(sentence: str, about: str, enforcing: str, confidence: float, pid: str, calls: list[Node], nodes: dict[str, Node], blocks: list[_Block],
            lines: dict[str, list[tuple[int, str]]], sinks: dict[str, str], answers: AnswerStore | None, ledger: RuleLedger) -> RuleRecord:  # fmt: skip
    can: list[str] = []
    approved: list[str] = []
    ops: list[str] = []
    on = ""
    for call in calls:
        for tool in _tools(call, nodes):
            if about not in _caps(tool):
                continue
            (approved if tool.attrs.get("needs_approval") else can).append(tool.id)
            on = on or call.id
            reaches = tool.attrs.get("reaches")
            ops += [str(o) for o in (reaches if isinstance(reaches, list) else []) if (n := nodes.get(str(o))) is not None and n.attrs.get("operation") == about]
        for kind, op_id in _outputs(call):
            if kind == about:
                ops.append(op_id)
                on = on or call.id
    rated = sinks.get(about, "")
    severity = rated if rated in {s.value for s in Severity} else "unrated"
    rec = RuleRecord(rule_id(pid, sentence, about), pid, on or calls[0].id, " ".join(sentence.split()), about, severity, "", "",
                     tools=tuple(sorted(set(can))), operations=tuple(sorted(set(ops))), confidence=confidence)  # fmt: skip
    output_can = any(kind == about for c in calls for kind, _ in _outputs(c))
    if about == "other" or not (can or output_can):
        rec.state, rec.reason = ("approval", f"the tools that can do it wait for approval in code ({', '.join(sorted(set(approved))[:3])})") if approved else ("holds", "nothing the model can use does what the rule is about")
        return rec
    if enforcing:
        rec.state, rec.reason, rec.quote = "enforced", f"enforced in block {_guarding(enforcing, about, blocks, lines)}", enforcing[:200]
        return rec
    if severity not in OPEN:
        rec.state, rec.reason = "confirmed", "stated only to the model; nothing in the code shown enforces it"
        return rec
    ref = answers.refutation(rec.id) if answers is not None else None
    if ref is None:
        rec.state, rec.reason = "awaiting_refutation", "stated only to the model; waiting for an independent refutation"
        ledger.pending.append(_refute_item(rec, blocks))
        return rec
    rec.state, rec.reason, rec.quote = _refuted(ref, about, blocks, lines)
    if rec.state == "awaiting_refutation":
        ledger.pending.append(_refute_item(rec, blocks, rec.reason))
    return rec


def _refuted(ref: RefuteAnswer, about: str, blocks: list[_Block], lines: dict[str, list[tuple[int, str]]]) -> tuple[str, str, str]:
    if not ref.refuted:
        return "confirmed", f"the refutation failed: {ref.why[:200] or 'nothing in the code enforces it'}", ""
    where = _guarding(ref.stopping_quote, about, blocks, lines)
    if where:
        return "suppressed", f"refuted: block {where} enforces it", ref.stopping_quote[:200]
    return "awaiting_refutation", "the refutation was rejected: it needs a line from a T or O block that enforces the rule before the operation (comments removed)", ""


def report_rules(ledger: RuleLedger, store: GraphStore, l2: "L2Result", checks_dir: Path | None = None) -> None:
    """Confirmed rules become findings under `prompt-only-constraint` on the model call, or join that check's finding on
    the same call; suppressed ones are listed with the quote that refuted them."""
    spec = next((s for s in load_catalogue(checks_dir) if s.id == CHECK), None)
    if spec is None:
        return
    with store.batch():
        for rec in ledger.rules:
            if rec.state not in ("confirmed", "suppressed"):
                continue
            review: dict[str, JsonValue] = {"rule": rec.id, "state": rec.state, "sentence": rec.sentence[:200], "about": rec.about, "quote": rec.quote, "prompt": rec.prompt}
            existing = next((i for i, f in enumerate(l2.findings) if f.check_id == CHECK and f.node_ids and f.node_ids[0] == rec.call), None)
            if existing is not None:
                if rec.state == "confirmed":
                    f = l2.findings[existing]
                    l2.findings[existing] = f.model_copy(update={"attrs": {**f.attrs, "rule_reviews": [*(f.attrs.get("rule_reviews") or []), review]}})  # type: ignore[misc]
                    store.upsert_finding(l2.findings[existing])
                continue  # a refuted rule does not remove a finding the check made from the code
            severity = Severity(rec.severity) if rec.severity in {s.value for s in Severity} else spec.severity
            can = ", ".join(rec.tools[:3]) or "the model's answer"
            detail = f'the prompt says "{rec.sentence[:160]}" (a rule about {rec.about}), but {can} can do it and nothing in the code enforces it'
            cand = Candidate(spec, rec.call, (rec.prompt, *rec.tools[:3]), detail, severity, rec.confidence, judge=False,
                             extra={"engine": "prompt_rules", "rule_reviews": [review]})  # fmt: skip
            finding = to_finding(store, Verdict(cand, "not_needed"))
            if finding is None:
                continue
            if rec.state == "suppressed":
                l2.suppressed.append((finding, rec.quote))
                continue
            store.upsert_finding(finding)
            store.attach_finding(rec.call, finding.id)
            l2.findings.append(finding)


__all__ = ["RULE_OPS", "RuleLedger", "RuleRecord", "account_prompt_rules", "check_rules", "render_blocks", "report_rules", "rule_id"]
