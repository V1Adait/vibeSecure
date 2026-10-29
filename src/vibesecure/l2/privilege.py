"""Engine `privilege`: a tool the model can call acts with the app's own power, not the user's.

A model acting for a signed-in user should only be able to do what that user may do. A tool breaks
that when its code reaches a store it writes or reads without filtering by the user (the tenancy
facts), or an outside service it calls with one key shared by every user (the credential facts).
Then whoever steers the model (the user, or text in its context) can act on any user's data with the
app's rights: the confused deputy (OWASP ASI03).

Per tool, from the facts already on the graph: the operations its code can reach (`reaches`), each
store operation's tenancy status and each outbound call's credential scope. A tool that a person
must approve first is left out (`skip_approved`). Writing without a filter by user is definite;
reading, or a shared key, goes to the judge. Nothing is sent to a model here.
"""

from pathlib import Path

from pydantic import JsonValue

from vibesecure.graph.store import GraphStore
from vibesecure.l2.candidates import Candidate, CandidateRun
from vibesecure.schema.catalogue import CheckSpec
from vibesecure.schema.finding import Severity
from vibesecure.schema.graph import NodeType


def _strs(value: object) -> list[str]:
    return [str(v) for v in value] if isinstance(value, list) else []


def run_privilege(store: GraphStore, root: Path, spec: CheckSpec) -> CandidateRun:
    out = CandidateRun()
    p = spec.params
    store_ops, outbound_ops = set(_strs(p.get("store_operations"))), set(_strs(p.get("outbound_operations")))
    scoped, writes = set(_strs(p.get("scoped_statuses"))), set(_strs(p.get("write_operations")))
    nodes = {n.id: n for n in store.nodes()}
    for tool in sorted((n for n in nodes.values() if n.type == NodeType.TOOL), key=lambda n: n.id):
        if p.get("skip_approved", True) and tool.attrs.get("needs_approval"):
            continue
        unscoped: list[str] = []
        shared_key: list[str] = []
        writes_unscoped = False
        for op_id in _strs(tool.attrs.get("reaches")):
            op = nodes.get(op_id)
            if op is None:
                continue
            kind = str(op.attrs.get("operation"))
            tenancy = op.attrs.get("tenancy")
            status = str(tenancy.get("status")) if isinstance(tenancy, dict) else "unreadable"
            if kind in store_ops and status not in scoped:
                unscoped.append(f"{kind} {op.name} ({status.replace('_', ' ')})")
                writes_unscoped = writes_unscoped or kind in writes
            credential = op.attrs.get("credential")
            if kind in outbound_ops and isinstance(credential, dict) and credential.get("scope") == "service":
                shared_key.append(f"{kind} {op.name} with {', '.join(_strs(credential.get('env'))[:2])}")
        if not unscoped and not shared_key:
            continue
        parts = ([f"reaches stores without a filter by user: {'; '.join(unscoped[:3])}"] if unscoped else []) + (
            [f"calls out with the app's own key: {'; '.join(shared_key[:3])}"] if shared_key else []
        )
        extra: dict[str, JsonValue] = {"engine": "privilege", "unscoped": [*unscoped[:10]], "shared_key": [*shared_key[:10]], "privilege": str(tool.attrs.get("privilege", ""))}
        out.candidates.append(Candidate(
            spec, tool.id, tuple(sorted(_strs(tool.attrs.get("reaches")))[:3]),
            f"the model can call {tool.name}, which " + " and ".join(parts) + ", so it acts with the app's rights rather than the user's",
            Severity.HIGH if writes_unscoped else Severity.MEDIUM, 0.6 if writes_unscoped else 0.5, judge=not writes_unscoped, extra=extra,
        ))  # fmt: skip
    return out


__all__ = ["run_privilege"]
