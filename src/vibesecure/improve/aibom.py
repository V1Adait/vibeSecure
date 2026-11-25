"""Posture's AI-BOM (docs/decisions.md, 2026-11-25): the AI parts of the app, as a CycloneDX file.

Code writes what it can find by shape, never from a list of known SDKs (CLAUDE.md: no predefined list gates detection):
- **models**: a model id given to a `model` setting (`model: "x"`, `model="x"`, `model: openai("x")`, `model_name`,
  `modelId`, `deployment_name`), with the wrapper's name as the provider when there is one;
- **MCP servers**: the `mcpServers` (or `servers`, in a file named for MCP) of any JSON config, and `mcp_servers` in TOML,
  with the command or URL and whether it names a fixed version; env values are never read;
- **libraries**: every package the app imports (the map scan's inventory), listed for the person, not judged.
The person's Claude Code then adds what code cannot tell (which libraries are AI SDKs, tools, agents, vector stores,
providers, and where each model is used), each with quotes code finds; it cannot remove or change code's entries.
"""

from __future__ import annotations

import json
import re
import tomllib
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from pydantic import BaseModel, ConfigDict, ValidationError

from vibesecure.l0.coverage import classify, list_files
from vibesecure.l2.verify import Repo as QuoteRepo
from vibesecure.report.common import tool_version
from vibesecure.schema.posture import AIBOM, AIComponent, AIKind
from vibesecure.schema.ship import Quote

MAX_FILE = 400_000  # bytes: larger files are not read for model ids
MAX_AGENT = 60  # components the agent may add
_MODEL = re.compile(r"""\b(?:model|model_name|modelId|model_id|modelName|deployment_name)\b["']?\s*[:=]\s*(?:([A-Za-z_][\w.]*)\(\s*)?["'`]([^"'`\s]{2,80})["'`]""")
_PIN = re.compile(r"@v?\d|==\d|:\d+\.\d+|sha256:")


def _read(root: Path, rel: str) -> str | None:
    p = root / rel
    try:
        return p.read_text(encoding="utf-8", errors="replace") if p.stat().st_size <= MAX_FILE else None
    except OSError:
        return None


def models(root: Path, files: list[str]) -> list[AIComponent]:
    found: dict[str, AIComponent] = {}
    for rel in files:
        if classify(rel)[0] != "code":
            continue
        text = _read(root, rel)
        if not text or "model" not in text.casefold():
            continue
        lines = text.splitlines()
        for m in _MODEL.finditer(text):
            provider, name = m.group(1), m.group(2)
            if "${" in name or name.startswith(("process.", "os.", "env")):
                continue  # a template or an env lookup: the id is not in the code
            line = text[: m.start()].count("\n")
            quote = lines[line].strip() if line < len(lines) else ""
            prev = found.get(name)
            q = [Quote(file=rel, quote=quote[:500])] if quote else []
            if prev is None:
                found[name] = AIComponent(kind=AIKind.MODEL, name=name, by="code", provider=provider, files=[rel], used_in=q)
            elif rel not in prev.files and len(prev.files) < 20:
                found[name] = prev.model_copy(update={"files": [*prev.files, rel], "used_in": [*prev.used_in, *q][:20]})
    return sorted(found.values(), key=lambda c: c.name)


def _servers(data: Any, mcp_named: bool) -> dict[str, Any]:
    if not isinstance(data, dict):
        return {}
    for key in ("mcpServers", "mcp_servers", *(("servers",) if mcp_named else ())):
        if isinstance(data.get(key), dict):
            return data[key]  # type: ignore[no-any-return]
    return {}


def mcp_servers(root: Path, files: list[str]) -> list[AIComponent]:
    out = []
    for rel in files:
        low = rel.casefold()
        if not low.endswith((".json", ".toml")) or classify(rel)[0] == "vendored":
            continue
        text = _read(root, rel)
        if not text or "servers" not in text.casefold():
            continue
        try:
            data = tomllib.loads(text) if low.endswith(".toml") else json.loads(text)
        except (ValueError, tomllib.TOMLDecodeError):
            continue
        for name, spec in _servers(data, "mcp" in Path(low).name).items():
            if not isinstance(spec, dict):
                continue
            if isinstance(spec.get("url"), str):
                detail = spec["url"]
                pinned = None  # a remote server: its version is the host's
            else:
                args = [str(a) for a in spec.get("args") or [] if isinstance(a, (str, int, float))]
                detail = " ".join([str(spec.get("command") or ""), *args]).strip()
                pinned = bool(_PIN.search(" ".join(args)))
            out.append(AIComponent(kind=AIKind.MCP_SERVER, name=str(name)[:200], by="code", files=[rel], pinned=pinned, detail=detail[:300]))
    return out


def from_code(root: Path, scan: dict[str, Any]) -> AIBOM:
    """Code's floor, from the repository and the map scan's package inventory (.cache/scan.json)."""
    files = list_files(root)
    libs = sorted({str(e.get("id")) for e in scan.get("externals") or [] if isinstance(e, dict) and e.get("id")})
    return AIBOM(components=[*models(root, files), *mcp_servers(root, files)], libraries=libs)


def context(bom: AIBOM) -> dict[str, Any]:
    return {"found_by_code": [{"kind": c.kind.value, "name": c.name, "provider": c.provider, "files": c.files[:10]} for c in bom.components],
            "libraries": bom.libraries[:400]}  # fmt: skip


# --- the agent's additions ------------------------------------------------------------------------------------------


class _Loose(BaseModel):
    model_config = ConfigDict(extra="ignore")


class _Quote(_Loose):
    file: str
    quote: str


class _Comp(_Loose):
    kind: str
    name: str
    provider: str | None = None
    version: str | None = None
    purpose: str = ""
    quotes: list[_Quote] = []


def check(raw: Any, bom: AIBOM, repo: QuoteRepo) -> AIBOM:
    """Code's entries, plus the agent's that code could check: a known kind, a name, and every quote found in its file.
    An agent entry with the same kind and name as one of code's only adds its quotes and purpose to it."""
    comps = {(c.kind, c.name.casefold()): c for c in bom.components}
    dropped: list[dict[str, str]] = []
    added = 0
    for item in raw if isinstance(raw, list) else []:
        try:
            a = _Comp.model_validate(item)
            kind = AIKind(a.kind)
        except (ValidationError, ValueError):
            dropped.append({"part": "AI-BOM entry", "reason": "not a valid entry or an unknown kind"})
            continue
        name = a.name.strip()[:200]
        quotes, why = [], None
        for q in a.quotes[:5]:
            rel = repo.rel(q.file)
            if rel is None or repo.find(rel, q.quote, 0) is None:
                why = f"the quote is not in {q.file}"
                break
            quotes.append(Quote(file=rel, quote=q.quote.strip()[:1000]))
        if not why and not quotes:
            why = "an entry needs a quote of the code that uses it"
        if not name or why:
            dropped.append({"part": f"AI-BOM {a.kind} {name[:60]}", "reason": why or "no name"})
            continue
        key = (kind, name.casefold())
        if key in comps:
            c = comps[key]
            comps[key] = c.model_copy(update={"used_in": [*c.used_in, *quotes][:20], "purpose": c.purpose or a.purpose.strip()[:300]})
            continue
        if added >= MAX_AGENT:
            dropped.append({"part": f"AI-BOM {a.kind} {name[:60]}", "reason": f"more than {MAX_AGENT} entries"})
            continue
        added += 1
        comps[key] = AIComponent(kind=kind, name=name, by="agent", provider=(a.provider or "").strip()[:100] or None,
                                 version=(a.version or "").strip()[:60] or None, purpose=a.purpose.strip()[:300], used_in=quotes)  # fmt: skip
    order = list(AIKind)
    out = sorted(comps.values(), key=lambda c: (order.index(c.kind), c.name.casefold()))
    return AIBOM(components=out, libraries=bom.libraries, dropped=[*bom.dropped, *dropped])


# --- CycloneDX ------------------------------------------------------------------------------------------------------

_TYPE = {AIKind.MODEL: "machine-learning-model", AIKind.LIBRARY: "library", AIKind.TOOL: "application", AIKind.AGENT: "application"}


def cyclonedx(bom: AIBOM, project: str, when: datetime | None = None) -> dict[str, Any]:
    """The AI-BOM as a CycloneDX 1.6 JSON document. Models, libraries, tools and agents are components; MCP servers,
    vector stores and providers are services. Where each is used goes in properties (`vibesecure:*`)."""
    components, services = [], []
    for n, c in enumerate(bom.components):
        props = [{"name": "vibesecure:kind", "value": c.kind.value}, {"name": "vibesecure:found_by", "value": c.by}]
        props += [{"name": "vibesecure:used_in", "value": f} for f in dict.fromkeys([*c.files, *(q.file for q in c.used_in)])]
        if c.pinned is not None:
            props.append({"name": "vibesecure:pinned", "value": str(c.pinned).lower()})
        entry: dict[str, Any] = {"bom-ref": f"ai-{n + 1}", "name": c.name}
        if c.provider:  # CycloneDX names a component's supplier and a service's provider
            entry["supplier" if c.kind in _TYPE else "provider"] = {"name": c.provider}
        if c.purpose or c.detail:
            entry["description"] = c.purpose or c.detail
        if c.kind in _TYPE:
            components.append({"type": _TYPE[c.kind], **entry, **({"version": c.version} if c.version else {}), "properties": props})
        else:
            if c.version:
                entry["version"] = c.version
            if c.kind is AIKind.MCP_SERVER and c.detail.startswith(("http://", "https://")):
                entry["endpoints"] = [c.detail]
            services.append({**entry, "properties": props})
    stamp = (when or datetime.now(UTC)).isoformat(timespec="seconds").replace("+00:00", "Z")
    return {"bomFormat": "CycloneDX", "specVersion": "1.6", "serialNumber": f"urn:uuid:{uuid.uuid4()}", "version": 1,
            "metadata": {"timestamp": stamp, "tools": {"components": [{"type": "application", "name": "vibesecure", "version": tool_version()}]},
                         "component": {"type": "application", "bom-ref": "app", "name": project}},
            "components": components, "services": services}  # fmt: skip
