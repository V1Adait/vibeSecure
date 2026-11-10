"""Path reviews: one item per path, fixed questions, every answer checked by code (coverage decisions 1 and 2).

Each path nobody has reviewed becomes one `review_path` item that stands alone: the code of every step on the path, what
code already found on it (its properties), and the fixed questions, in order. The user's coding agent (Gru) can hand it
to a fresh subagent (a minion) with nothing else.

An answer counts only when code can check it, with comments removed from the code shown:
- vulnerable: a mechanism and a quote for each step, every quote found in the code shown;
- not vulnerable: a quoted defence that stops it, a quoted line showing it is a designed feature, or a quoted line
  challenging the trust label (the label is code's; opinion cannot lower it); or every file on the path is test code;
- unclear: kept unreviewed.
An answer that fails is rejected with the reason, and the item is asked again.

A high, critical or unrated claim that passed is not yet a finding: a separate `refute` item is created, carrying the
claim (its mechanism and quoted steps) and the path, and none of the first answer's reasoning, for a different minion.
A refutation counts only with the quoted code that stops the attack. A failed refutation makes the claim confirmed; a
quoted one suppresses it, listed with the quote. Lower severities are confirmed once the claim passes.

A confirmed path is reported under the existing check for its operation (decided 2026-11-09); when that check already
has a finding on the same operation, the review is attached to it rather than reported twice.

A defence often lives outside the code the data passed through: route middleware, a dependency or decorator, a check in
a caller, an approval gate on the tool. So an item also shows, as `gate` blocks, the defences code knows run before the
operation on this path, and a minion that still cannot decide may name more functions by id (`need_code`); code checks
each id exists and shows its code in the next round (decided 2026-11-09, option C). A quote counts as a defence only
from the path's own code or a gate block: requested code that code cannot confirm runs before the operation on this
path, or that is test code, is shown as a `context` block and is never evidence.

Like paths are asked once (decided 2026-11-10). Paths with the same kind of way in into the same function form a
family (the second benchmark had 1,485 paths in about 100 families). A family of up to ASK_ALL paths is asked whole:
holding a few back saves little and costs another scan. Of a larger one, ASK_PER_FAMILY are asked in one scan. An answer to one is then tried on the others by the same code checks, against each path's own code: a path
takes the answer only when every quote the answer rests on is found in its own code too. A path the answer does not
fit is asked itself in a later scan. Nothing is closed on likeness alone, and a path that is not asked yet stays
unreviewed in the report.
"""

import re
from pathlib import Path
from typing import TYPE_CHECKING, NamedTuple

from pydantic import JsonValue

from vibesecure.graph.store import GraphStore
from vibesecure.l1.answers import AGENT_CONFIDENCE_CAP, AnswerStore, PathAnswer, RefuteAnswer
from vibesecure.l1.pending import PendingItem
from vibesecure.l1.slices import RedactMap, build_slice
from vibesecure.l1.untrusted import code_without_comments, normalise_for_match
from vibesecure.l2.candidates import Candidate
from vibesecure.l2.catalogue_loader import load_catalogue
from vibesecure.l2.emit import to_finding
from vibesecure.l2.judge import Verdict
from vibesecure.schema.finding import Severity
from vibesecure.schema.graph import Node, NodeType

if TYPE_CHECKING:
    from vibesecure.l2.engine import L2Result
    from vibesecure.l2.paths import PathLedger, PathRecord

MIN_QUOTE = 4
OPEN = frozenset({"critical", "high", "unrated"})  # claims at these severities get a refutation before they are reported
RANK = {s: i for i, s in enumerate(("critical", "high", "unrated", "medium", "low", "info"))}
_TEST_FILE = re.compile(r"(^|/)(tests?|__tests__|spec)/|(^|/)test_[^/]*$|_test\.[a-z]+$|\.(test|spec)\.[a-z]+$")
_NUMBERED = re.compile(r"^\s*\d+ \| ?(.*)$")
_HEADER = re.compile(r"^([A-Z])(\d*) \| ")  # a block's label: A..H the path's own steps, G1.. gates, C1.. context
MAX_BLOCK_LINES = 40
ASK_ALL = 5  # a family this small is asked whole
ASK_PER_FAMILY = 2  # of a larger family, the paths asked in one scan; the rest wait to see whether the answers fit them too
REQUESTABLE = (NodeType.FUNCTION, NodeType.HANDLER, NodeType.MIDDLEWARE)
Gate = tuple[str, int, int, str, str]  # (file, first line, last line, "gate" or "context", why it is shown)
# The check a confirmed path is reported under, by its operation (decided 2026-11-09).
CHECK_FOR = {
    **{op: "untrusted-input-to-dangerous-call" for op in ("shell", "code_exec", "deserialize", "db_read", "db_write", "file_read", "file_write", "http_request")},
    **{op: "untrusted-content-steers-privileged-model" for op in ("llm_call", "agent_run", "mcp_client")},
    **{op: "untrusted-input-to-memory-or-tool" for op in ("vector_write", "queue")},
}  # fmt: skip

QUESTIONS = """Answer in order, from the code shown only:
1. designed_feature: is this a designed feature doing what it says (a CLI that runs the command it is given)? If so, quote the line that shows it (designed_feature_quote).
2. reachable_in_production: can production code reach it, not only tests?
3. attacker_controls_input: the trust label above was set by code from who controls the data when the program runs. You may challenge it only by quoting code (trust_challenge_quote), never by opinion.
4. defence: is there a defence on the way that really stops it (none, partial, stops_it)? Read the defence's own code; a library defence known only from memory does not count. Quote the line that stops it (defence_quote).
5. gain: what does the attacker gain that they did not have?
Then give verdict (vulnerable, not_vulnerable, unclear), the mechanism in one or two sentences, and step_quotes: one line copied from the code for each step from the way in to the operation. Comments are not evidence.
Blocks A, B, C... are the path's own steps; blocks G1, G2... are gates that code confirmed run before the operation on this path; a defence may be quoted from either. Blocks C1, C2... are context only and never count as evidence.
If a check, validator or approval that may stop it is not in the code shown, name its function id in need_code (ids look like the ones under "Functions on the path") and answer unclear; its code is shown in the next round."""

REFUTE = """Another reader made the claim above about this path. Try to refute it from the code shown: is there code on this path that stops the attack (a check that rejects the input, a fixed list of allowed values, a sandbox, an approval before the operation)? Refute only by copying that code into stopping_quote; comments and names are not evidence. Blocks A, B, C... and gates G1, G2... count; context blocks C1, C2... do not. If code that may stop it is not shown, name its function id in need_code and answer refuted false; its code is shown in the next round and your answer is asked again. If nothing in the code shown stops it, answer refuted false."""


class Code(NamedTuple):
    """The code an item shows, as plain text with comments removed, which quotes are matched against."""

    path: str  # the path's own steps
    gate: str = ""  # code confirmed to run before the operation on this path (never context blocks)


def code_for(root: Path, spans: tuple[tuple[str, int, int], ...], redact: RedactMap | None, gates: tuple[Gate, ...] = ()) -> tuple[str, Code]:
    """(the labelled, numbered blocks an item shows; the same code as plain text)."""
    shown, path, gate = [], [], []
    for label, (file, first, last) in zip("ABCDEFGH", spans):
        sl = build_slice(root, file, first, last, redact, context=0)
        if sl is None:
            continue
        shown.append(f"{label} | {file}:{sl.start_line}-{sl.end_line}\n{sl.numbered}")
        path.append(code_without_comments(sl.text))
    n = {"gate": 0, "context": 0}
    for file, first, last, kind, why in gates:
        sl = build_slice(root, file, first, last, redact, context=0)
        if sl is None:
            continue
        n[kind] += 1
        head = f"G{n[kind]} | gate, runs before the operation ({why})" if kind == "gate" else f"C{n[kind]} | context only, not evidence ({why})"
        shown.append(f"{head} | {file}:{sl.start_line}-{sl.end_line}\n{sl.numbered}")
        if kind == "gate":
            gate.append(code_without_comments(sl.text))
    return "\n\n".join(shown), Code("\n".join(path), "\n".join(gate))


def plain_from_shown(shown: str) -> Code:
    """The plain code inside an item's numbered blocks (as `pending.json` holds them), comments removed, by block kind."""
    path: list[str] = []
    gate: list[str] = []
    current: list[str] = []
    kind = "path"

    def close() -> None:
        if current and kind != "context":
            (gate if kind == "gate" else path).append(code_without_comments("\n".join(current)))
        current.clear()

    for line in shown.splitlines():
        head = _HEADER.match(line)
        if head:
            close()
            kind = "path" if not head.group(2) else "gate" if head.group(1) == "G" else "context"
        elif m := _NUMBERED.match(line):
            current.append(m.group(1))
    close()
    return Code("\n".join(path), "\n".join(gate))


def _found(quote: str, plain_norm: str) -> bool:
    return len(quote.strip()) >= MIN_QUOTE and normalise_for_match(quote) in plain_norm


def is_test_file(file: str) -> bool:
    return bool(_TEST_FILE.search(file.replace("\\", "/")))


def check_path_answer(ans: PathAnswer, code: Code | str, files: list[str]) -> tuple[str, str, str]:
    """(outcome, why, quote). outcome: vulnerable, not_vulnerable, unclear or rejected. Step quotes must come from the
    path's own code; a defence, feature or trust quote from that code or a gate block."""
    code = code if isinstance(code, Code) else Code(code)
    steps_norm = normalise_for_match(code.path)
    norm = normalise_for_match(code.path + "\n" + code.gate)
    if ans.verdict == "unclear":
        return "unclear", "your coding agent could not tell from the code shown", ""
    if ans.verdict == "not_vulnerable":
        if ans.defence == "stops_it" and _found(ans.defence_quote, norm):
            return "not_vulnerable", "a defence on the path stops it", ans.defence_quote[:200]
        if ans.designed_feature and _found(ans.designed_feature_quote, norm):
            return "not_vulnerable", "a designed feature doing what it says", ans.designed_feature_quote[:200]
        if not ans.attacker_controls_input and _found(ans.trust_challenge_quote, norm):
            return "not_vulnerable", "the code shows the input is not controlled from outside", ans.trust_challenge_quote[:200]
        if not ans.reachable_in_production and files and all(is_test_file(f) for f in files):
            return "not_vulnerable", "only test code is on the path", ""
        return "rejected", "not vulnerable needs a quoted defence, feature or trust line found in the code shown (comments removed)", ""
    if ans.defence == "stops_it" or not ans.reachable_in_production:
        return "rejected", "a vulnerable verdict cannot also say a defence stops it or that production code cannot reach it", ""
    if not ans.mechanism.strip() or not ans.step_quotes:
        return "rejected", "a vulnerable verdict needs the mechanism and a quote for each step", ""
    missing = [q for q in ans.step_quotes if not _found(q, steps_norm)]
    if missing:
        return "rejected", f"{len(missing)} step quote(s) are not in the code shown with comments removed (first: {missing[0][:60]!r})", ""
    return "vulnerable", ans.mechanism.strip()[:400], ""


def check_refutation(ans: RefuteAnswer, code: Code | str) -> tuple[str, str, str]:
    """(outcome, why, quote). outcome: refuted, stands or rejected. The stopping quote may come from a gate block."""
    code = code if isinstance(code, Code) else Code(code)
    if not ans.refuted:
        return "stands", ans.why[:200] or "the refutation found nothing that stops it", ""
    if _found(ans.stopping_quote, normalise_for_match(code.path + "\n" + code.gate)):
        return "refuted", ans.why[:200] or "code on the path stops it", ans.stopping_quote[:200]
    return "rejected", "a refutation needs the code that stops the attack, quoted from the code shown (comments removed)", ""


def _summary(rec: "PathRecord") -> str:
    way = f"{rec.kind} input ({rec.trust}) from {rec.source}" if rec.source else "no known way in (review it as if reachable)"
    props = "; ".join(f"{k}: {v.get('status') if isinstance(v, dict) else v}" for k, v in rec.properties.items())
    frames = f"\nFunctions on the path: {', '.join(rec.frames)}." if rec.frames else ""
    return f"Path: {way} reaches the {rec.operation} call {rec.operation_node} ({rec.file}:{rec.line}). Severity set by code: {rec.severity}.\nWhat code found on it: {props}.{frames}"


def review_item(rec: "PathRecord", rejected: str = "") -> PendingItem:
    detail = _summary(rec) + "\n" + QUESTIONS + (f"\nYour earlier answer was not used: {rejected}." if rejected else "")
    return PendingItem("review_path", f"review:{rec.id}", rec.operation_node, rejected or f"nobody has reviewed this {rec.severity} path yet",
                       rec.file, rec.line, detail=detail, spans=rec.spans, severity=rec.severity, rejected=rejected, gates=rec.gates)  # fmt: skip


def refute_detail(mechanism: str, quotes: list[str], summary: str) -> str:
    """What a refute item says: the claim (mechanism and quoted steps), the path's summary, the instruction. Built the
    same way by the scan and by `review answer`."""
    steps = "\n".join(f"- {q[:160]}" for q in quotes[:12])
    return f"Claim to test: {mechanism}\nSteps the claim quotes:\n{steps}\n{summary}\n{REFUTE}"


def refute_item(rec: "PathRecord", mechanism: str, quotes: list[str], rejected: str = "") -> PendingItem:
    """The claim and the path, nothing of the first answer's reasoning (decision 2)."""
    detail = refute_detail(mechanism, quotes, _summary(rec)) + (f"\nYour earlier answer was not used: {rejected}." if rejected else "")
    return PendingItem("refute", f"refute:{rec.id}", rec.operation_node, rejected or f"a {rec.severity} claim waits for an independent refutation",
                       rec.file, rec.line, detail=detail, spans=rec.spans, severity=rec.severity, rejected=rejected, gates=rec.gates,
                       claim_from=f"review:{rec.id}")  # fmt: skip


def _requested(rec: "PathRecord", item_id: str, answers: AnswerStore | None, nodes: dict[str, Node]) -> tuple[list[Gate], str]:
    """The code the agent asked to see for this item, as blocks, and why the item must be asked again (fresh code to
    show, or ids that name no function); "" when the latest answer can be used."""
    req = answers.code_request(item_id) if answers is not None else None
    if req is None:
        return [], ""
    blocks: list[Gate] = []
    shown: list[str] = []
    bad: list[str] = []
    for fid in req.ids:
        node = nodes.get(fid)
        if node is None or node.type not in REQUESTABLE:
            bad += [fid] if fid in req.fresh else []
            continue
        ev = node.evidence
        confirmed = fid in rec.before and not is_test_file(ev.file)
        why = f"asked for: {fid}; code confirms it runs before the operation" if confirmed else f"asked for: {fid}; code could not confirm it runs before the operation on this path"
        blocks.append((ev.file, ev.start_line, min(ev.end_line, ev.start_line + MAX_BLOCK_LINES), "gate" if confirmed else "context", why))
        shown += [fid] if fid in req.fresh else []
    again = []
    if shown:
        again.append(f"the code you asked for is shown ({', '.join(shown)})")
    if bad:
        again.append(f"no function has the id(s) {', '.join(b[:80] for b in bad)}; use ids like those under Functions on the path")
    return blocks, "; ".join(again)


def _merged(gates: tuple[Gate, ...], more: list[Gate]) -> tuple[Gate, ...]:
    """Add blocks not already shown; a requested function code already shows as a gate stays a gate."""
    seen = {g[:3] for g in gates}
    return gates + tuple(g for g in more if g[:3] not in seen)


def family(rec: "PathRecord") -> str:
    """Paths that ask nearly the same thing: the same kind of way in, into the same function."""
    tail = rec.operation_node.split("#", 1)[-1]
    head, _, n = tail.rpartition("#")
    return f"{rec.kind}>{head if head and n.isdigit() else tail}"


def _takes_like_answer(rec: "PathRecord", reviewed: "list[tuple[PathRecord, PathAnswer]]", root: Path, answers: AnswerStore | None,
                       redact: RedactMap | None, ledger: "PathLedger") -> bool:  # fmt: skip
    """Try the answers given for like paths on this one, each checked against this path's own code. True when one fits."""
    if not reviewed:
        return False
    _, plain = code_for(root, rec.spans, redact, rec.gates)
    files = [f for f, _, _ in rec.spans]
    for like, ans in reviewed:
        outcome, why, quote = check_path_answer(ans, plain, files)
        same = f"same answer as the like path {like.id}, and its quotes are in this path's code too"
        if like.outcome == "not_vulnerable":
            if outcome != "not_vulnerable":
                continue
            rec.state, rec.reason, rec.outcome, rec.quote = "reviewed", f"{why} ({same})", "not_vulnerable", quote
            return True
        if outcome != "vulnerable" or (rec.severity in OPEN and like.severity not in OPEN):
            continue
        rec.state = "reviewed"
        rec.claim = {**like.claim, "mechanism": why, "like": like.id}
        if rec.severity not in OPEN or like.outcome == "confirmed":
            rec.reason, rec.outcome = f"claim checked against the code ({same})", "confirmed"
        elif like.outcome == "awaiting_refutation":
            rec.reason, rec.outcome = f"claim checked ({same}); waiting for that path's refutation", "awaiting_refutation"
        else:  # the like path was refuted: this one is, only if the code that stopped it is here too
            ref = answers.refutation(like.id) if answers is not None else None
            r_outcome, r_why, r_quote = check_refutation(ref, plain) if ref is not None else ("stands", "", "")
            if r_outcome == "refuted":
                rec.reason, rec.outcome, rec.quote = f"refuted: {r_why} ({same})", "suppressed", r_quote
            else:
                rec.reason, rec.outcome = "claim checked; the code that refuted a like path is not on this one, so it waits for its own refutation", "awaiting_refutation"
                ledger.pending.append(refute_item(rec, why, list(ans.step_quotes)))
        return True
    return False


def review_paths(ledger: "PathLedger", root: Path, answers: AnswerStore | None, redact: RedactMap | None, nodes: dict[str, Node] | None = None) -> None:
    """Apply the agent's answers to the ledger's records and list the items still needed, most severe first. `nodes`:
    the graph's nodes, which a requested function id must name."""
    nodes = nodes or {}
    waiting: list[PathRecord] = []  # no answer of their own yet
    reviewed: dict[str, list[tuple[PathRecord, PathAnswer]]] = {}  # family -> the answers that passed the checks
    asked_in: dict[str, int] = {}
    for rec in sorted(ledger.paths, key=lambda p: (RANK.get(p.severity, 9), not p.source, p.operation_node, p.source)):
        if rec.state not in ("unreviewed", "blocked"):
            continue
        if answers is None or answers.path_review(rec.id) is None:
            waiting.append(rec)
            continue
        before = len(ledger.pending)
        ans = _review_one(rec, ledger, root, answers, redact, nodes)
        if ans is not None:
            reviewed.setdefault(family(rec), []).append((rec, ans))
        if len(ledger.pending) > before:
            asked_in[family(rec)] = asked_in.get(family(rec), 0) + 1
    size: dict[str, int] = {}
    for rec in waiting:
        size[family(rec)] = size.get(family(rec), 0) + 1
    for rec in waiting:
        fam = family(rec)
        asked, _ = _requested(rec, f"review:{rec.id}", answers, nodes)
        rec.gates = _merged(rec.gates, asked)
        if _takes_like_answer(rec, reviewed.get(fam, []), root, answers, redact, ledger):
            continue
        if size[fam] <= ASK_ALL or asked_in.get(fam, 0) < ASK_PER_FAMILY:
            asked_in[fam] = asked_in.get(fam, 0) + 1
            ledger.pending.append(review_item(rec))
        else:
            rec.reason = f"not asked yet: {ASK_PER_FAMILY} like paths (the same kind of way in, into the same function) are reviewed first"


def _review_one(rec: "PathRecord", ledger: "PathLedger", root: Path, answers: AnswerStore | None, redact: RedactMap | None, nodes: dict[str, Node]) -> PathAnswer | None:
    """Apply this path's own answer. Returns the answer when it passed the checks and settled a verdict (so like paths
    may try it), else None."""
    asked, again = _requested(rec, f"review:{rec.id}", answers, nodes)
    rec.gates = _merged(rec.gates, asked)
    ans = answers.path_review(rec.id) if answers is not None else None
    if ans is None:
        return None
    if again:  # the agent asked for code it has not seen yet: show it and ask again
        rec.reason = f"waiting for an answer with the code your coding agent asked for: {again}"
        ledger.pending.append(review_item(rec, again))
        return None
    _, plain = code_for(root, rec.spans, redact, rec.gates)
    outcome, why, quote = check_path_answer(ans, plain, [f for f, _, _ in rec.spans])
    if outcome == "rejected":
        rec.reason = f"your coding agent's answer was rejected: {why}"
        ledger.pending.append(review_item(rec, why))
        return None
    if outcome == "unclear":
        rec.reason, rec.outcome = why, "unclear"
        return None
    rec.state = "reviewed"
    if outcome == "not_vulnerable":
        rec.reason, rec.outcome, rec.quote = why, "not_vulnerable", quote
        return ans
    rec.claim = {"mechanism": why, "step_quotes": [q[:200] for q in ans.step_quotes[:12]], "gain": ans.gain[:200], "confidence": min(AGENT_CONFIDENCE_CAP, ans.confidence)}
    if rec.severity not in OPEN:
        rec.reason, rec.outcome = "claim checked against the code", "confirmed"
        return ans
    ref = answers.refutation(rec.id) if answers is not None else None
    asked, again = _requested(rec, f"refute:{rec.id}", answers, nodes)
    rec.gates = _merged(rec.gates, asked)
    if ref is not None and again:
        rec.reason, rec.outcome = f"waiting for a refutation with the code it asked for: {again}", "awaiting_refutation"
        ledger.pending.append(refute_item(rec, why, list(ans.step_quotes), again))
        return ans
    if asked:  # the refuter's own requested code counts for its stopping quote
        _, plain = code_for(root, rec.spans, redact, rec.gates)
    if ref is None:
        rec.reason, rec.outcome = "claim checked; waiting for an independent refutation", "awaiting_refutation"
        ledger.pending.append(refute_item(rec, why, list(ans.step_quotes)))
        return ans
    r_outcome, r_why, r_quote = check_refutation(ref, plain)
    if r_outcome == "rejected":
        rec.reason, rec.outcome = f"the refutation was rejected: {r_why}", "awaiting_refutation"
        ledger.pending.append(refute_item(rec, why, list(ans.step_quotes), r_why))
    elif r_outcome == "refuted":
        rec.reason, rec.outcome, rec.quote = f"refuted: {r_why}", "suppressed", r_quote
    else:
        rec.reason, rec.outcome = f"the refutation failed: {r_why}", "confirmed"
    return ans


def report_paths(ledger: "PathLedger", store: GraphStore, l2: "L2Result", checks_dir: Path | None = None) -> None:
    """Confirmed paths become findings under the check for their operation, or join that check's finding on the same
    operation; suppressed ones are listed with the quote that refuted them."""
    specs = {s.id: s for s in load_catalogue(checks_dir)}
    with store.batch():
        for rec in ledger.paths:
            if rec.outcome not in ("confirmed", "suppressed"):
                continue
            spec = specs.get(CHECK_FOR.get(rec.operation, ""))
            if spec is None:
                continue
            review: dict[str, JsonValue] = {"path": rec.id, "outcome": rec.outcome, "claim": rec.claim, "quote": rec.quote, "source": rec.source}
            existing = next((i for i, f in enumerate(l2.findings) if f.check_id == spec.id and f.node_ids and f.node_ids[0] == rec.operation_node), None)
            if existing is not None:
                if rec.outcome == "confirmed":
                    f = l2.findings[existing]
                    reviews = [*(f.attrs.get("path_reviews") or []), review]  # type: ignore[misc]
                    l2.findings[existing] = f.model_copy(update={"attrs": {**f.attrs, "path_reviews": reviews}})
                    store.upsert_finding(l2.findings[existing])
                continue  # a refuted path does not remove a finding the check made from the code
            severity = Severity(rec.severity) if rec.severity in {s.value for s in Severity} else spec.severity
            mechanism = str(rec.claim.get("mechanism", "")) if isinstance(rec.claim, dict) else ""
            detail = f"{rec.kind} input ({rec.trust}) reaches the {rec.operation} call: {mechanism}" if rec.source else f"{rec.operation} call with no known way in: {mechanism}"
            conf = rec.claim.get("confidence", 0.5) if isinstance(rec.claim, dict) else 0.5
            cand = Candidate(spec, rec.operation_node, (rec.source,) if rec.source else (), detail, severity, float(conf) if isinstance(conf, (int, float)) else 0.5,
                             judge=False, extra={"engine": "path_review", "path_reviews": [review]})  # fmt: skip
            finding = to_finding(store, Verdict(cand, "not_needed"))
            if finding is None:
                continue
            if rec.outcome == "suppressed":
                l2.suppressed.append((finding, rec.quote))
                continue
            store.upsert_finding(finding)
            store.attach_finding(rec.operation_node, finding.id)
            l2.findings.append(finding)


__all__ = ["ASK_PER_FAMILY", "CHECK_FOR", "OPEN", "QUESTIONS", "Code", "Gate", "check_path_answer", "check_refutation", "code_for", "family", "plain_from_shown", "refute_detail", "refute_item", "report_paths", "review_item", "review_paths"]
