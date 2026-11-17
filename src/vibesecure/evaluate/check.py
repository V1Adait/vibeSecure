"""The code check on generated test cases and endpoints (docs/decisions.md, 2026-11-17, option C).

The person's Claude Code proposes endpoints and cases; nothing it says is taken on its word. Code keeps a proposal only
when what it claims can be found:
- an endpoint's method and path match a route the scan found (path parameters such as :id, {id}, [id] or <id> match any
  one segment);
- every tool a case names (expected or forbidden) appears as an identifier in the repository's own source;
- every source a case quotes is found in that file by the review's quote check (l2/verify.Repo), and no file Gitleaks
  flagged can be cited;
- a case's feature has an endpoint that passed.
Everything dropped is kept with its reason, so the person sees what was thrown away and why, never a silent guess.
"""

from __future__ import annotations

import re
from typing import Any

from pydantic import ValidationError

from vibesecure.l0.coverage import classify, list_files
from vibesecure.l2.verify import Repo
from vibesecure.schema.evaluate import EvalCase, FeatureEndpoint, Origin

MAX_FILE = 1_000_000  # larger files are not searched for tool names
_IDENT = re.compile(r"[A-Za-z_][A-Za-z0-9_\-]*")
_PARAM = re.compile(r"^(:\w+\??|\{[^/}]+\}|\[\[?\.{0,3}[^/\]]+\]\]?|<[^/>]+>|\*)$")


def scan_routes(scan: dict[str, Any]) -> list[tuple[str, str]]:
    """(METHOD, path) of every route in the map's scan.json."""
    return [(str(r.get("method", "")).upper(), str(r.get("path", ""))) for r in scan.get("routes") or []]


def _route_matches(route: str, path: str) -> bool:
    want = [s for s in path.split("?")[0].strip("/").split("/") if s]
    have = [s for s in route.strip("/").split("/") if s]
    if len(want) != len(have):
        return False
    return all(h == w or bool(_PARAM.match(h)) for h, w in zip(have, want, strict=True))


def check_endpoint(ep: FeatureEndpoint, routes: list[tuple[str, str]]) -> str | None:
    """None when the endpoint matches a scanned route, else why not."""
    for method, route in routes:
        if method in (ep.method.value, "ALL", "ANY", "*") and _route_matches(route, ep.path):
            return None
    return f"{ep.method.value} {ep.path} is not a route the scan found"


class ToolIndex:
    """Every identifier in the repository's own source (vendored folders, binaries, large files and files that hold a
    secret are left out), read once."""

    def __init__(self, repo: Repo) -> None:
        self.names: set[str] = set()
        for rel in list_files(repo.root):
            if classify(rel)[0] == "vendored" or rel in repo.denied:
                continue
            path = repo.root / rel
            try:
                if path.stat().st_size > MAX_FILE:
                    continue
                data = path.read_bytes()
            except OSError:
                continue
            if b"\0" in data[:4096]:
                continue
            self.names.update(_IDENT.findall(data.decode("utf-8", errors="replace")))

    def has(self, name: str) -> bool:
        return name in self.names


def check_case(case: EvalCase, repo: Repo, tools: ToolIndex, features: set[str]) -> str | None:
    """None when every claim in the case is found, else the first reason it is not."""
    if case.feature not in features:
        return f"no confirmed endpoint for feature {case.feature!r}"
    for name in [t.name for t in case.expected_tools] + list(case.forbidden_tools):
        if not tools.has(name):
            return f"tool {name!r} is not in the repository's source"
    for s in case.sources:
        rel = repo.rel(s.file)
        if rel is None:
            return f"source {s.file!r} is not a readable file in the repository"
        if repo.find(rel, s.quote, 0) is None:
            return f"the quote from {rel} is not in that file"
    return None


def check_proposal(raw_endpoints: list[Any], raw_cases: list[Any], repo: Repo, routes: list[tuple[str, str]]
                   ) -> tuple[list[FeatureEndpoint], list[EvalCase], list[dict[str, str]]]:
    """Validate and check what the agent proposed. Returns the endpoints and cases kept, and every one dropped with its
    reason. Kept endpoints are never confirmed here: the person confirms each before anything is sent."""
    dropped: list[dict[str, str]] = []
    endpoints: list[FeatureEndpoint] = []
    for raw in raw_endpoints:
        label = str(raw.get("feature", "?")) if isinstance(raw, dict) else "?"
        try:
            ep = FeatureEndpoint.model_validate({**raw, "confirmed": False} if isinstance(raw, dict) else raw)
        except ValidationError as err:
            dropped.append({"kind": "endpoint", "what": label, "reason": _first(err)})
            continue
        why = check_endpoint(ep, routes)
        if why is None and any(e.feature == ep.feature for e in endpoints):
            why = "a second endpoint for the same feature"
        if why:
            dropped.append({"kind": "endpoint", "what": label, "reason": why})
        else:
            endpoints.append(ep)

    features = {e.feature for e in endpoints}
    tools = ToolIndex(repo)
    cases: list[EvalCase] = []
    for raw in raw_cases:
        label = str(raw.get("id") or (raw.get("turns") or ["?"])[0]) if isinstance(raw, dict) else "?"
        try:
            case = EvalCase.model_validate({**raw, "origin": Origin.GENERATED} if isinstance(raw, dict) else raw)
        except ValidationError as err:
            dropped.append({"kind": "case", "what": label, "reason": _first(err)})
            continue
        why = check_case(case, repo, tools, features)
        if why is None and any(c.id == case.id for c in cases):
            why = "a second case with the same id"
        if why:
            dropped.append({"kind": "case", "what": label, "reason": why})
        else:
            cases.append(case)
    return endpoints, cases, dropped


def _first(err: ValidationError) -> str:
    e = err.errors()[0]
    where = ".".join(str(p) for p in e.get("loc", ()))
    return f"{where}: {e.get('msg', 'invalid')}" if where else str(e.get("msg", "invalid"))
