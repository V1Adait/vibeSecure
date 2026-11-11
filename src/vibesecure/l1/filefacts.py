"""What one source file holds, from its syntax tree and its text: the facts the map is drawn from.

Per file: the functions and classes it defines (with their extent), calls to built-in names that
matter (`eval`, `exec`, `open`, `fetch`...), HTTP calls to a path (l1/httpcalls.py), outside hosts it
names, whether it runs as a script, and its size. Nothing is resolved across files here and nothing
is executed; the result is cached by the file's content, so an unchanged file is never read twice.
"""

import os
import re
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

from vibesecure.cache.content_hash_cache import ContentHashCache, hash_bytes
from vibesecure.l0.coverage import classify, package_bin_files
from vibesecure.l1.httpcalls import extract_calls
from vibesecure.l1.inventory import MAX_FILE_BYTES, looks_generated
from vibesecure.l1.parse import ParsedFile, language_for, parse_source, walk
from vibesecure.l1.usage import symbol_of, symbol_ranges
from vibesecure.schema.evidence import Frozen

FACTS_VERSION = "1"
PARALLEL_MIN_FILES = 200
MAX_WORKERS = 8
MAX_HOSTS = 20
MAX_CALLS = 60
# Names that are called without an import. What each one does is decided by the knowledge packs, not here.
PY_BUILTINS = frozenset({"eval", "exec", "compile", "open", "__import__", "input"})
JS_GLOBALS = frozenset({"eval", "fetch", "Function", "require"})
_MAIN_GUARD = re.compile(rb"""^if\s+__name__\s*==\s*["']__main__["']\s*:""", re.M)
_SHEBANG = re.compile(rb"^#!.*\b(python|node|deno|bun)")


class Definition(Frozen):
    symbol: str  # "ChatService.run"; the node id is `file::symbol`
    kind: str  # function or class
    start_line: int
    end_line: int
    start_byte: int
    end_byte: int


class BareCall(Frozen):
    name: str  # the built-in or global called
    symbol: str  # the function it is in, "<module>" at top level
    start_line: int
    end_line: int
    start_byte: int
    end_byte: int
    is_new: bool = False  # `new Function(...)`


class RequestSite(Frozen):
    path: str
    method: str
    line: int


class FileFacts(Frozen):
    file: str
    language: str
    lines: int
    definitions: list[Definition] = []
    bare_calls: list[BareCall] = []
    requests: list[RequestSite] = []
    hosts: list[str] = []
    runs_as_script: bool = False


def _bare_calls(pf: ParsedFile) -> list[BareCall]:
    python = pf.language == "python"
    wanted = PY_BUILTINS if python else JS_GLOBALS
    kinds = ("call",) if python else ("call_expression", "new_expression")
    out: list[BareCall] = []
    for node in walk(pf.root):
        if node.type not in kinds:
            continue
        fn = node.child_by_field_name("function") or node.child_by_field_name("constructor")
        if fn is None or fn.type != "identifier":
            continue
        name = pf.text(fn)
        if name in wanted:
            out.append(BareCall(name=name, symbol=symbol_of(pf, fn), start_line=node.start_point[0] + 1, end_line=node.end_point[0] + 1,
                                start_byte=node.start_byte, end_byte=node.end_byte, is_new=node.type == "new_expression"))  # fmt: skip
    return out


def file_facts(path: str, source: bytes) -> FileFacts | None:
    pf = parse_source(path, source)
    if pf is None:
        return None
    text = source.decode("utf-8", errors="replace")
    requests, hosts = extract_calls(text)
    return FileFacts(
        file=path, language=pf.language, lines=text.count("\n") + 1,
        definitions=[Definition(**r.model_dump()) for r in symbol_ranges(pf)],
        bare_calls=_bare_calls(pf),
        requests=[RequestSite(path=c.path, method=c.method, line=c.line) for c in requests[:MAX_CALLS]],
        hosts=sorted({h for h, _ in hosts})[:MAX_HOSTS],
        runs_as_script=bool(_MAIN_GUARD.search(source) or _SHEBANG.match(source)),
    )  # fmt: skip


def _job(job: tuple[str, bytes]) -> str | None:
    facts = file_facts(*job)
    return None if facts is None else facts.model_dump_json()


def _run(jobs: list[tuple[str, bytes]]) -> list[str | None]:
    workers = min(MAX_WORKERS, (os.cpu_count() or 1) - 1)
    if len(jobs) >= PARALLEL_MIN_FILES and workers >= 2:
        try:
            with ProcessPoolExecutor(max_workers=workers) as pool:
                return list(pool.map(_job, jobs, chunksize=8))
        except Exception:  # noqa: BLE001  (worker processes cannot be started here: same result, only slower)
            pass
    return [_job(job) for job in jobs]


def build_file_facts(root: Path, files: list[str], cache: ContentHashCache | None = None) -> dict[str, FileFacts]:
    """Facts for every source file of the repo's own code (third-party and generated folders are left out)."""
    kept = package_bin_files(root, files)
    found: dict[str, FileFacts] = {}
    jobs: list[tuple[str, bytes]] = []
    digests: list[str] = []
    for rel in files:
        if language_for(rel) is None or classify(rel, kept)[0] == "vendored":
            continue
        try:
            source = (root / rel).read_bytes()
        except OSError:
            continue
        if len(source) > MAX_FILE_BYTES or looks_generated(source):
            continue
        digest = hash_bytes(source)
        hit = cache.get(digest, "file-facts", FACTS_VERSION) if cache is not None else None
        if hit is not None:
            cached = FileFacts.model_validate_json(hit)
            found[rel] = cached if cached.file == rel else cached.model_copy(update={"file": rel})  # the same bytes under another name
            continue
        jobs.append((rel, source))
        digests.append(digest)
    results = _run(jobs)
    if cache is not None:
        cache.put_many([(d, "file-facts", FACTS_VERSION, payload) for d, payload in zip(digests, results, strict=True) if payload is not None])
    for (rel, _), payload in zip(jobs, results, strict=True):
        if payload is not None:
            found[rel] = FileFacts.model_validate_json(payload)
    return dict(sorted(found.items()))


__all__ = ["BareCall", "Definition", "FileFacts", "RequestSite", "build_file_facts", "file_facts"]
