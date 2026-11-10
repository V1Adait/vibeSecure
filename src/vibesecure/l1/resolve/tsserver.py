"""Asks the TypeScript 7 language server where a call goes.

The server is the pinned native compiler (tsbinary.py) run as a separate process over stdio. It
reads the repo's source and tsconfig, never runs it: its environment is stripped, with an empty PATH
so it cannot start npm or node (no type acquisition, no scripts), and its working directory is an
empty scratch folder. We only open documents and ask for definitions. Anything that goes wrong
(a timeout, a crash, no answer) leaves the baseline result in place; nothing here is required.
"""

import asyncio
import contextlib
import logging
import os
import tempfile
from dataclasses import dataclass, field
from pathlib import Path

from lsprotocol import types as lsp
from pygls.lsp.client import LanguageClient
from pygls.uris import to_fs_path

MAX_QUERIES = 20_000  # a question takes about 4 ms once the project is loaded
INIT_TIMEOUT = 60.0
TOTAL_TIMEOUT = 300.0
STOP_TIMEOUT = 5.0
CONCURRENCY = 32


@dataclass(frozen=True)
class Query:
    file: str  # repo-relative path
    line: int  # 0-based
    character: int  # 0-based, in UTF-16 code units (the protocol's default)


@dataclass(frozen=True)
class Location:
    file: str  # repo-relative path
    line: int
    character: int


@dataclass
class ServerAnswers:
    locations: dict[int, list[Location]] = field(default_factory=dict)  # query index -> repo locations
    outside: set[int] = field(default_factory=set)  # answered, but the target is not in the repo's source
    version: str = ""
    failures: list[str] = field(default_factory=list)


def utf16_column(line_text: str, byte_column: int) -> int:
    """LSP columns count UTF-16 code units; tree-sitter's count bytes of UTF-8."""
    prefix = line_text.encode("utf-8")[:byte_column].decode("utf-8", errors="ignore")
    return len(prefix.encode("utf-16-le")) // 2


def _relative(root: Path, uri: str) -> str | None:
    path = to_fs_path(uri)
    if path is None:
        return None
    try:
        return Path(path).resolve().relative_to(root).as_posix()
    except (ValueError, OSError):
        return None


def _targets(result: object) -> list[tuple[str, lsp.Position]]:
    items = result if isinstance(result, list) else [result] if result is not None else []
    out: list[tuple[str, lsp.Position]] = []
    for item in items:
        if isinstance(item, lsp.Location):
            out.append((item.uri, item.range.start))
        elif isinstance(item, lsp.LocationLink):
            out.append((item.target_uri, item.target_selection_range.start))
    return out


async def _run(exe: Path, root: Path, texts: dict[str, str], queries: list[Query], out: ServerAnswers) -> None:
    client = LanguageClient("vibesecure", "0")
    env = {"PATH": "", **({"SystemRoot": os.environ["SystemRoot"]} if "SystemRoot" in os.environ else {})}
    with tempfile.TemporaryDirectory() as scratch:
        await client.start_io(str(exe), "--lsp", "--stdio", env=env, cwd=scratch)
        try:
            init = await asyncio.wait_for(client.initialize_async(lsp.InitializeParams(
                process_id=os.getpid(), root_uri=root.as_uri(), capabilities=lsp.ClientCapabilities(),
                workspace_folders=[lsp.WorkspaceFolder(uri=root.as_uri(), name="repo")],
            )), INIT_TIMEOUT)  # fmt: skip
            out.version = init.server_info.version if init.server_info and init.server_info.version else ""
            client.initialized(lsp.InitializedParams())
            opened: set[str] = set()
            for q in queries:
                if q.file not in opened:
                    opened.add(q.file)
                    language = "typescriptreact" if q.file.endswith((".tsx", ".jsx")) else "typescript" if q.file.endswith((".ts", ".mts", ".cts")) else "javascript"
                    client.text_document_did_open(lsp.DidOpenTextDocumentParams(
                        lsp.TextDocumentItem((root / q.file).as_uri(), language, 1, texts[q.file])))  # fmt: skip
            gate = asyncio.Semaphore(CONCURRENCY)

            async def ask(i: int, q: Query) -> None:
                async with gate:
                    # No timeout per question: the first ones wait while the server loads the project, and
                    # cancelling one makes its late answer an error. One limit for the whole batch instead.
                    try:
                        result = await client.text_document_definition_async(lsp.DefinitionParams(
                            lsp.TextDocumentIdentifier((root / q.file).as_uri()), lsp.Position(q.line, q.character)))  # fmt: skip
                    except Exception as exc:  # the server refusing one question must not lose the others
                        out.failures.append(f"{q.file}:{q.line + 1}: {type(exc).__name__}")
                        return
                targets = _targets(result)
                found = [Location(rel, pos.line, pos.character) for uri, pos in targets if (rel := _relative(root, uri)) is not None and "node_modules/" not in rel]
                if found:
                    out.locations[i] = found
                elif targets:
                    out.outside.add(i)

            await asyncio.wait_for(asyncio.gather(*(ask(i, q) for i, q in enumerate(queries))), TOTAL_TIMEOUT)
            await asyncio.wait_for(client.shutdown_async(None), STOP_TIMEOUT)
            client.exit(None)
        finally:
            # pygls's stop() waits for the server to exit and never ends it. After a timeout nobody has told the server
            # to exit, so that wait never returned and the whole scan hung. Give a server that was asked to exit a
            # moment, then end it ourselves; stopping is bounded too.
            server = getattr(client, "_server", None)
            if server is not None and server.returncode is None:
                try:
                    await asyncio.wait_for(server.wait(), STOP_TIMEOUT)
                except (TimeoutError, asyncio.TimeoutError):
                    with contextlib.suppress(ProcessLookupError, OSError):
                        server.kill()
            with contextlib.suppress(Exception):
                await asyncio.wait_for(client.stop(), STOP_TIMEOUT)


def ask_definitions(exe: Path, root: Path, texts: dict[str, str], queries: list[Query]) -> ServerAnswers:
    """Definitions for `queries` (documents given in `texts`, by repo-relative path)."""
    out = ServerAnswers()
    if not queries:
        return out
    for noisy in ("pygls", "pygls.protocol.json_rpc"):
        logging.getLogger(noisy).setLevel(logging.CRITICAL)  # late answers to abandoned questions are logged as errors
    # Same order as the files, so the server works through one document at a time.
    ordered = sorted(range(len(queries[:MAX_QUERIES])), key=lambda i: (queries[i].file, queries[i].line, queries[i].character))
    try:
        sub = ServerAnswers()
        asyncio.run(_run(exe, root.resolve(), texts, [queries[i] for i in ordered], sub))
        out.version, out.failures = sub.version, sub.failures
        out.locations = {ordered[j]: locs for j, locs in sub.locations.items()}
        out.outside = {ordered[j] for j in sub.outside}
    except Exception as exc:  # nothing here is required: any failure leaves the baseline result
        out.failures.append(f"typescript server stopped: {type(exc).__name__}: {exc}"[:200])
    return out
