"""Run the mypy worker on the repo's Python files and turn its answers into byte-span facts.

The worker runs as `python -I -m vibesecure.l1.resolve.mypy_worker` with our own interpreter, a
stripped environment and an empty working directory in our cache; the repo's files go to it as
text. Its positions (line, UTF-8 byte column) are converted to byte offsets here, so the facts
join the tree-sitter call sites exactly.
"""

import json
import shutil
import sys
import uuid
from dataclasses import dataclass, field
from pathlib import Path

from vibesecure.l0.runner import run
from vibesecure.l1.resolve.modules import partition

WORKER = "vibesecure.l1.resolve.mypy_worker"
PROTOCOL = 1
BOM = b"\xef\xbb\xbf"


@dataclass(frozen=True, slots=True)
class Target:
    module: str
    qualname: str | None  # None for a function defined inside another function
    line: int
    kind: str  # "function" or "class"
    name: str
    ctor: bool = False
    dunder_call: bool = False


@dataclass(frozen=True, slots=True)
class Origin:
    """A call into a package mypy could not see (third-party packages are never installed)."""

    name: str  # "<importing module>.<local name>", e.g. "backend.app.agent.loop.BaseChatModel"
    chain: tuple[str, ...]  # (".astream",) or (".OpenAI", "()", ".chat", ...)
    derived: bool  # on a value made from the import, not on the import itself


@dataclass(frozen=True, slots=True)
class CallFact:
    start_byte: int
    end_byte: int
    targets: tuple[Target, ...] = ()
    origin: Origin | None = None
    field: tuple[str, str] | None = None  # (class fullname, attribute) for `obj.attr(...)` on a field
    variable: str | None = None  # name of a variable holding what is called
    why: str | None = None
    receiver: str | None = None  # fullname of the repo class `obj` is declared as, for `obj.method(...)`


@dataclass
class FileFacts:
    module: str
    calls: dict[int, CallFact]  # by end byte: no two calls in a file end at the same byte
    refs: dict[tuple[int, int], Target]  # expressions that name a function or class without calling it
    fields: dict[tuple[int, int], tuple[str, str]]  # `obj.attr` reads/writes of a repo class field
    untyped: set[tuple[int, int]]  # `obj.attr` where mypy has no type for obj


@dataclass(frozen=True, slots=True)
class ClassFact:
    fullname: str
    module: str
    file: str | None  # the repo file that defines it (module names can repeat across builds)
    qualname: str | None
    line: int
    name: str
    ancestors: tuple[str, ...]  # method resolution order, without the class itself
    protocol: bool
    unresolved_base: bool
    methods: tuple[str, ...]
    fields: tuple[str, ...] | None  # dataclass field order, when mypy knows it
    implements: tuple[str, ...]


@dataclass
class MypyFacts:
    version: str
    files: dict[str, FileFacts]
    classes: list[ClassFact]
    excluded: dict[str, str]
    seconds: float
    failures: list[str] = field(default_factory=list)


def _line_starts(data: bytes) -> list[int]:
    starts = [0]
    i = data.find(b"\n")
    while i != -1:
        starts.append(i + 1)
        i = data.find(b"\n", i + 1)
    return starts


class _Offsets:
    def __init__(self, data: bytes) -> None:
        self.starts = _line_starts(data)
        self.bom = len(BOM) if data.startswith(BOM) else 0

    def byte(self, line: int, col: int) -> int | None:
        if line < 1 or line > len(self.starts):
            return None
        return self.starts[line - 1] + col + (self.bom if line == 1 else 0)

    def span(self, s: list[int] | None) -> tuple[int, int] | None:
        if not s:
            return None
        a, b = self.byte(s[0], s[1]), self.byte(s[2], s[3])
        return None if a is None or b is None else (a, b)


def _target(t: dict[str, object]) -> Target:
    return Target(
        module=str(t["m"]), qualname=None if t.get("q") is None else str(t["q"]), line=int(t["l"]),  # type: ignore[call-overload]
        kind=str(t.get("k", "function")), name=str(t.get("n", "")), ctor=bool(t.get("ctor")),
        dunder_call=bool(t.get("dunder_call")),
    )  # fmt: skip


def run_mypy(
    sources: dict[str, bytes],
    modules: dict[str, str],
    work_root: Path,
    timeout: float,
    python_version: tuple[int, int] | None = None,
    groups: list[list[str]] | None = None,
) -> MypyFacts:
    """Analyse `sources` ({file: bytes}) with the module names in `modules`. Never raises for a
    worker problem: a crash or timeout comes back as a failure with every file excluded."""
    version = python_version or (sys.version_info.major, sys.version_info.minor)
    work = work_root / f"mypy-{uuid.uuid4().hex[:12]}"
    work_root.mkdir(parents=True, exist_ok=True)
    work.mkdir(mode=0o700)  # the request holds the repo's source text: owner-only, removed afterwards
    try:
        files = {f: m for f, m in modules.items() if f in sources}
        builds = [
            [{"path": f, "module": files[f], "text": sources[f].decode("utf-8-sig", errors="replace")} for f in group]
            for group in (groups if groups is not None else partition(files))
            if all(f in files for f in group)
        ]
        request = {"protocol": PROTOCOL, "python_version": list(version), "builds": builds}
        (work / "request.json").write_text(json.dumps(request), encoding="utf-8")
        result = run(
            [sys.executable, "-I", "-m", WORKER, str(work / "request.json"), str(work / "response.json")],
            cwd=work, timeout=timeout,
        )  # fmt: skip
        response_path = work / "response.json"
        if result.timed_out or result.returncode != 0 or not response_path.exists():
            reason = "timed out" if result.timed_out else f"exit {result.returncode}: {result.stderr.strip()[-300:]}"
            return MypyFacts("", {}, [], {f: f"type analysis failed ({reason})" for f in files}, result.duration_s, [reason])
        raw = json.loads(response_path.read_text(encoding="utf-8"))
    finally:
        shutil.rmtree(work, ignore_errors=True)
    return _convert(raw, sources, result.duration_s)


def _convert(raw: dict[str, object], sources: dict[str, bytes], seconds: float) -> MypyFacts:
    files: dict[str, FileFacts] = {}
    for path, d in raw.get("files", {}).items():  # type: ignore[attr-defined]
        data = sources.get(path)
        if data is None:
            continue
        off = _Offsets(data)
        calls: dict[int, CallFact] = {}
        for c in d["calls"]:
            span = off.span(c.get("s"))
            if span is None:
                continue
            x = c.get("x")
            calls[span[1]] = CallFact(
                start_byte=span[0], end_byte=span[1],
                targets=tuple(_target(t) for t in c.get("t", ())),
                origin=Origin(x["name"], tuple(x.get("chain") or ()), bool(x.get("derived"))) if x else None,
                field=(c["f"]["c"], c["f"]["a"]) if c.get("f") else None,
                variable=c.get("v"), why=c.get("why"), receiver=c.get("r"),
            )  # fmt: skip
        refs: dict[tuple[int, int], Target] = {}
        for r in d["refs"]:
            span = off.span(r.get("s"))
            if span is not None:
                refs[span] = _target(r["t"])
        fields: dict[tuple[int, int], tuple[str, str]] = {}
        for f in d["fields"]:
            span = off.span(f.get("s"))
            if span is not None:
                fields[span] = (f["c"], f["a"])
        untyped = {span for s in d.get("untyped", ()) if (span := off.span(s)) is not None}
        files[path] = FileFacts(module=d["module"], calls=calls, refs=refs, fields=fields, untyped=untyped)
    classes = [
        ClassFact(
            fullname=c["fn"], module=c["m"], file=c.get("p"), qualname=c.get("q"), line=int(c["l"]), name=c.get("n", ""),
            ancestors=tuple(c.get("mro", ())), protocol=bool(c.get("protocol")), unresolved_base=bool(c.get("unresolved_base")),
            methods=tuple(c.get("methods", ())), fields=tuple(c["fields"]) if c.get("fields") is not None else None,
            implements=tuple(c.get("implements", ())),
        )  # fmt: skip
        for c in raw.get("classes", ())  # type: ignore[attr-defined]
    ]
    excluded = {e["path"]: e["reason"] for e in raw.get("excluded", ())}  # type: ignore[attr-defined]
    failures = [f"{f['files']} files: {f['error']}" for f in raw.get("failures", ())]  # type: ignore[attr-defined]
    return MypyFacts(str(raw.get("mypy_version", "")), files, classes, excluded, seconds, failures)
