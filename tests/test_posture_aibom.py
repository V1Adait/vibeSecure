"""Posture's AI-BOM (docs/decisions.md, 2026-11-25): code finds model ids and MCP servers by shape (no list of SDKs), the
agent's additions count only with quotes code finds, and the CycloneDX file."""

from __future__ import annotations

import json
from pathlib import Path

from vibesecure.improve import aibom
from vibesecure.l0.coverage import list_files
from vibesecure.l2.verify import Repo as QuoteRepo
from vibesecure.schema.posture import AIBOM, AIComponent, AIKind


def _repo(tmp_path: Path, files: dict[str, str]) -> Path:
    root = tmp_path / "app"
    for rel, text in files.items():
        (root / rel).parent.mkdir(parents=True, exist_ok=True)
        (root / rel).write_text(text, encoding="utf-8")
    return root


def test_model_ids_are_found_by_shape_with_the_wrapper_as_provider(tmp_path: Path) -> None:
    root = _repo(tmp_path, {
        "app/route.ts": 'const r = streamText({ model: openai("gpt-4o-mini"), messages })\n',
        "agent.py": 'llm = ChatThing(model_name="acme-reasoner-2")\nclient.create(model="claude-sonnet-5-5")\n',
        "other.py": 'client.create(model="claude-sonnet-5-5")\nm = Model(model=os.environ["MODEL"])\n',
        "tpl.ts": "const x = { model: `${base}-large` }\n",
        "README.md": 'model: "not-code"\n',
    })  # fmt: skip
    found = {c.name: c for c in aibom.models(root, list_files(root))}
    assert sorted(found) == ["acme-reasoner-2", "claude-sonnet-5-5", "gpt-4o-mini"]  # an invented SDK is found too
    assert found["gpt-4o-mini"].provider == "openai" and found["gpt-4o-mini"].used_in[0].file == "app/route.ts"
    assert found["claude-sonnet-5-5"].files == ["agent.py", "other.py"] and found["claude-sonnet-5-5"].by == "code"


def test_mcp_servers_from_json_and_toml_never_read_env_values(tmp_path: Path) -> None:
    root = _repo(tmp_path, {
        ".mcp.json": json.dumps({"mcpServers": {
            "files": {"command": "npx", "args": ["-y", "@acme/files-mcp@1.2.3"], "env": {"TOKEN": "secret-value"}},
            "loose": {"command": "npx", "args": ["-y", "@acme/loose-mcp"]},
            "remote": {"url": "https://mcp.example.com/sse"}}}),
        ".vscode/mcp.json": json.dumps({"servers": {"db": {"command": "uvx", "args": ["db-mcp==0.4.0"]}}}),
        "config.toml": '[mcp_servers.search]\ncommand = "search-mcp"\nargs = []\n',
        "package.json": json.dumps({"servers": {"not": {"command": "x"}}}),  # "servers" only counts in a file named for MCP
    })  # fmt: skip
    found = {c.name: c for c in aibom.mcp_servers(root, list_files(root))}
    assert sorted(found) == ["db", "files", "loose", "remote", "search"]
    assert found["files"].pinned is True and found["loose"].pinned is False and found["db"].pinned is True
    assert found["remote"].pinned is None and found["remote"].detail == "https://mcp.example.com/sse"
    assert "secret-value" not in json.dumps([c.model_dump() for c in found.values()])


def test_libraries_come_from_the_scan_inventory_unjudged(tmp_path: Path) -> None:
    root = _repo(tmp_path, {"a.py": "x = 1\n"})
    bom = aibom.from_code(root, {"externals": [{"id": "npm:ai"}, {"id": "npm:react"}, {"id": "npm:ai"}]})
    assert bom.libraries == ["npm:ai", "npm:react"] and bom.components == []


def test_the_agents_entries_count_only_with_quotes_and_never_change_codes(tmp_path: Path) -> None:
    root = _repo(tmp_path, {"route.ts": 'import { streamText } from "ai";\nmodel: openai("gpt-4o-mini"),\n', "tools.ts": "saveNote: tool({\n"})
    code = AIBOM(components=[AIComponent(kind=AIKind.MODEL, name="gpt-4o-mini", by="code", provider="openai", files=["route.ts"])])
    raw = [
        {"kind": "library", "name": "ai", "purpose": "streams the chat", "quotes": [{"file": "route.ts", "quote": 'import { streamText } from "ai";'}]},
        {"kind": "model", "name": "gpt-4o-mini", "provider": "someone else", "purpose": "the chat model", "quotes": [{"file": "route.ts", "quote": 'model: openai("gpt-4o-mini"),'}]},
        {"kind": "tool", "name": "saveNote", "quotes": [{"file": "tools.ts", "quote": "deleteEverything: tool({"}]},
        {"kind": "spaceship", "name": "x", "quotes": []},
        {"kind": "vector_store", "name": "pinecone", "quotes": []},
    ]  # fmt: skip
    bom = aibom.check(raw, code, QuoteRepo(root, [], None))
    by = {c.name: c for c in bom.components}
    assert sorted(by) == ["ai", "gpt-4o-mini"]
    assert by["ai"].by == "agent" and by["ai"].kind is AIKind.LIBRARY and by["ai"].purpose == "streams the chat"
    assert by["gpt-4o-mini"].by == "code" and by["gpt-4o-mini"].provider == "openai"  # code's entry is not changed
    assert by["gpt-4o-mini"].purpose == "the chat model" and by["gpt-4o-mini"].used_in[0].file == "route.ts"  # only added to
    assert [d["reason"] for d in bom.dropped] == ["the quote is not in tools.ts", "not a valid entry or an unknown kind",
                                                  "an entry needs a quote of the code that uses it"]  # fmt: skip
    assert aibom.check("nonsense", code, QuoteRepo(root, [], None)).components == code.components


def test_cyclonedx_puts_models_and_libraries_in_components_and_servers_in_services() -> None:
    bom = AIBOM(components=[
        AIComponent(kind=AIKind.MODEL, name="gpt-4o-mini", by="code", provider="openai", files=["route.ts"]),
        AIComponent(kind=AIKind.LIBRARY, name="ai", by="agent", version="4.0.0", purpose="streams the chat"),
        AIComponent(kind=AIKind.MCP_SERVER, name="remote", by="code", files=[".mcp.json"], detail="https://mcp.example.com/sse"),
        AIComponent(kind=AIKind.MCP_SERVER, name="loose", by="code", files=[".mcp.json"], pinned=False, detail="npx -y loose"),
    ])  # fmt: skip
    doc = aibom.cyclonedx(bom, "notes-app")
    assert doc["bomFormat"] == "CycloneDX" and doc["specVersion"] == "1.6" and doc["serialNumber"].startswith("urn:uuid:")
    assert doc["metadata"]["component"]["name"] == "notes-app"
    model, lib = doc["components"]
    assert model["type"] == "machine-learning-model" and model["supplier"] == {"name": "openai"}
    assert {"name": "vibesecure:used_in", "value": "route.ts"} in model["properties"]
    assert lib["type"] == "library" and lib["version"] == "4.0.0" and lib["description"] == "streams the chat"
    remote, loose = doc["services"]
    assert remote["endpoints"] == ["https://mcp.example.com/sse"]
    assert {"name": "vibesecure:pinned", "value": "false"} in loose["properties"]
    assert len({c["bom-ref"] for c in [*doc["components"], *doc["services"]]}) == 4
    json.dumps(doc)  # plain JSON
