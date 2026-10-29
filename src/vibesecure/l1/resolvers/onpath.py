"""Which unresolved calls are worth a model's time: those a program entry point can reach (D3, option B).

An unresolved call matters when it could sit on a path from outside data to something risky. Before
the labelling and flow stages have run, the side nobody can see is what the call leads to (that is
exactly what is unresolved), so the test is the side we can see: can an entry point reach the
function that makes the call, at any depth? Entry points are the functions that serve a route and
the functions handed to a library (route registrations, callbacks, tools). A call in code that no
entry point reaches blocks no path, so it is not asked about; it stays in the ledger as unresolved.

When no entry point is known (a command-line tool, a script, a library) every function counts: the
alternative is to resolve nothing. The per-scan item caps and the money cap still apply on top.

This is the interim step. Once the L2 engines exist, the resolver is to be asked only when a path
query meets an unresolved call (D3, option A); that replaces the reachability test here.
"""

from collections import deque
from dataclasses import dataclass

from vibesecure.l1.endpoints import EndpointDef
from vibesecure.l1.launch import LaunchPoint, launch_functions
from vibesecure.l1.resolve.callgraph import CodeGraph


@dataclass(frozen=True)
class OnPath:
    relevant: frozenset[str] | None  # functions an entry point reaches; None when no entry point is known
    entries: int

    def includes(self, function: str) -> bool:
        return self.relevant is None or function in self.relevant


def entry_functions(cg: CodeGraph, endpoints: list[EndpointDef], launch: list[LaunchPoint] | None = None) -> set[str]:
    """Functions that outside input can start: route handlers, other launch points (launch.py) and functions handed to a library."""
    entries = {ep.handler_id or f"{ep.file}::{ep.handler}" for ep in endpoints}
    entries |= launch_functions(launch or [])
    entries |= {e.callee for e in cg.edges if e.kind == "handed_to"}
    entries = {e for e in entries if e in cg.definitions}
    # The top-level code of a file that serves routes runs when the app starts.
    return entries | {m for e in entries if (m := f"{cg.definitions[e].file}::<module>") in cg.definitions}


def find_on_path(cg: CodeGraph, endpoints: list[EndpointDef], launch: list[LaunchPoint] | None = None) -> OnPath:
    entries = entry_functions(cg, endpoints, launch)
    if not entries:
        return OnPath(None, 0)
    callees: dict[str, set[str]] = {}
    for e in cg.edges:
        callees.setdefault(e.caller, set()).add(e.callee)
    seen, queue = set(entries), deque(entries)
    while queue:
        node = queue.popleft()
        for nxt in callees.get(node, ()):
            if nxt not in seen:
                seen.add(nxt)
                queue.append(nxt)
    return OnPath(frozenset(seen), len(entries))
