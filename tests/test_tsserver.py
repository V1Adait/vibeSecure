"""The TypeScript language server: pinned download, and its answers placing calls the syntax pass cannot.

No test downloads the binary or starts a server. The recorded answers in tests/data were captured
from the real TypeScript 7.0.2 server on fixtures/ts-types.
"""

import base64
import hashlib
import io
import json
import tarfile
from pathlib import Path
from typing import Any

import pytest

import vibesecure.l1.resolve.callgraph as callgraph
from vibesecure.l0.binaries import ChecksumMismatch, UnsupportedPlatform
from vibesecure.l0.coverage import list_files
from vibesecure.l1.inventory import build_inventory
from vibesecure.l1.resolve import CodeGraph, build_code_graph
from vibesecure.l1.resolve.tsbinary import PlatformPin, TsServerPin, _unpack, ensure_tsserver, load_pin
from vibesecure.l1.resolve.tsserver import Location, Query, ServerAnswers, utf16_column

FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "ts-types"
RECORDED = json.loads((Path(__file__).parent / "data" / "ts_types_answers.json").read_text(encoding="utf-8"))["answers"]


def replay(extra: dict[tuple[str, int, int], list[Location]] | None = None) -> object:
    known = {(a["file"], a["line"], a["character"]): [Location(*loc) for loc in a["locations"]] for a in RECORDED}
    known.update(extra or {})

    def ask(exe: Path, root: Path, texts: dict[str, str], queries: list[Query]) -> ServerAnswers:
        out = ServerAnswers(version="7.0.2")
        for i, q in enumerate(queries):
            if locs := known.get((q.file, q.line, q.character)):
                out.locations[i] = locs
        return out

    return ask


def graph(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, ask: object | None, server: bool = True) -> CodeGraph:
    files = list_files(FIXTURE)
    monkeypatch.setattr(callgraph, "ask_definitions", ask)
    return build_code_graph(FIXTURE, files, build_inventory(FIXTURE, files), tmp_path, ts_server=(lambda: Path("tsc")) if server else None)


def edges(cg: CodeGraph) -> set[tuple[str, str, str]]:
    return {(e.caller, e.callee, e.method) for e in cg.edges}


def test_the_server_places_typed_receivers_and_this_fields(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    without = edges(graph(tmp_path, monkeypatch, None, server=False))
    cg = graph(tmp_path, monkeypatch, replay())
    got = edges(cg)
    assert ("src/app.ts::handler", "src/service.ts::Service.run", "types") in got  # `svc = make(); svc.run()`
    assert ("src/app.ts::viaParameter", "src/service.ts::Service.run", "types") in got  # a typed parameter
    assert ("src/service.ts::Service.run", "src/service.ts::Repo.find", "types") in got  # `this.repo.find()`
    assert not any(c == "src/service.ts::Service.run" and m == "types" for c, _, m in without)  # the baseline could not
    assert cg.stats.ts_version == "7.0.2" and cg.stats.ts_resolved == 3 and cg.stats.ts_queries == 3  # `callback()` names no repo function: not asked
    assert not any(e.caller == "src/app.ts::neverResolvable" for e in cg.edges)  # a callback parameter stays unresolved


def test_an_answer_that_is_a_parameter_is_not_the_function(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # `svc.run(id)` (line 5) is asked about; the server is made to point at the parameter `callback` on
    # neverResolvable's header line instead of at `run`. A parameter on a function's first line is not that function.
    assert any((a["file"], a["line"], a["character"]) == ("src/app.ts", 4, 13) for a in RECORDED)  # it was queried
    ask = replay({("src/app.ts", 4, 13): [Location("src/app.ts", 11, 32)]})
    cg = graph(tmp_path, monkeypatch, ask)
    assert not any(e.caller == "src/app.ts::handler" and e.method == "types" for e in cg.edges)
    assert not any(e.callee == "src/app.ts::neverResolvable" for e in cg.edges)


def test_names_that_no_repo_function_has_are_not_asked(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    asked: list[Any] = []

    def ask(exe: Path, root: Path, texts: dict[str, str], queries: list[Any]) -> ServerAnswers:
        asked.extend(queries)
        return ServerAnswers(version="7.0.2")

    graph(tmp_path, monkeypatch, ask)
    assert asked and all(q.file in ("src/app.ts", "src/service.ts") for q in asked) and len(asked) == 3  # `callback()` is left out


def test_without_a_server_nothing_changes(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    cg = graph(tmp_path, monkeypatch, replay(), server=False)
    assert cg.stats.ts_queries == 0 and not any(e.method == "types" for e in cg.edges)


def test_columns_are_utf16_units() -> None:
    assert utf16_column("const x = 1;", 6) == 6
    assert utf16_column("const é = f();", 9) == 8  # `é` is two bytes in UTF-8 and one UTF-16 unit
    assert utf16_column("const 😀 = f();", 11) == 9  # four bytes in UTF-8 and two UTF-16 units


# ------------------------------------------------------------------------------------ download


def package(files: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        for name, data in files.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def pin_for(data: bytes) -> TsServerPin:
    integrity = "sha512-" + base64.b64encode(hashlib.sha512(data).digest()).decode()
    return TsServerPin(version="9.9.9", license="Apache-2.0", platforms={"linux-x86_64": PlatformPin(url="https://example.invalid/ts.tgz", integrity=integrity, executable="lib/tsc")})


def fetcher(data: bytes, calls: list[str]):  # type: ignore[no-untyped-def]
    def fetch(url: str, dest: Path) -> None:
        calls.append(url)
        dest.write_bytes(data)

    return fetch


def test_the_pinned_package_is_verified_unpacked_and_cached(tmp_path: Path) -> None:
    data = package({"package/lib/tsc": b"binary", "package/lib/lib.es5.d.ts": b"declare", "package/../evil": b"x", "package/LICENSE": b"l"})
    calls: list[str] = []
    exe = ensure_tsserver(tmp_path, fetcher(data, calls), pin_for(data), "linux-x86_64")
    assert exe.read_bytes() == b"binary" and (exe.parent / "lib.es5.d.ts").exists()
    assert not (tmp_path / "bin" / "typescript" / "evil").exists() and not (tmp_path / "evil").exists()  # names are checked
    assert ensure_tsserver(tmp_path, fetcher(data, calls), pin_for(data), "linux-x86_64") == exe and len(calls) == 1  # cached


def test_a_package_that_differs_from_the_pin_is_a_hard_failure(tmp_path: Path) -> None:
    good = package({"package/lib/tsc": b"binary"})
    with pytest.raises(ChecksumMismatch):
        ensure_tsserver(tmp_path, fetcher(package({"package/lib/tsc": b"tampered"}), []), pin_for(good), "linux-x86_64")
    assert not (tmp_path / "bin" / "typescript" / "9.9.9" / "linux-x86_64" / "lib" / "tsc").exists()  # nothing was unpacked


def test_an_executable_changed_after_install_is_a_hard_failure(tmp_path: Path) -> None:
    data = package({"package/lib/tsc": b"binary"})
    exe = ensure_tsserver(tmp_path, fetcher(data, []), pin_for(data), "linux-x86_64")
    exe.write_bytes(b"swapped")
    with pytest.raises(ChecksumMismatch):
        ensure_tsserver(tmp_path, fetcher(data, []), pin_for(data), "linux-x86_64")


def test_a_platform_without_a_pin_is_reported(tmp_path: Path) -> None:
    data = package({"package/lib/tsc": b"binary"})
    with pytest.raises(UnsupportedPlatform):
        ensure_tsserver(tmp_path, fetcher(data, []), pin_for(data), "plan9-mips")


def test_the_shipped_pins_cover_the_common_platforms() -> None:
    pin = load_pin()
    assert pin.version == "7.0.2" and pin.license == "Apache-2.0"
    assert {"windows-x86_64", "linux-x86_64", "linux-aarch64", "darwin-aarch64", "darwin-x86_64"} <= set(pin.platforms)
    assert all(p.url.startswith("https://registry.npmjs.org/") and p.integrity.startswith("sha512-") for p in pin.platforms.values())


def test_unpack_skips_links_and_absolute_names(tmp_path: Path) -> None:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        link = tarfile.TarInfo("package/lib/link")
        link.type, link.linkname = tarfile.SYMTYPE, "/etc/passwd"
        tar.addfile(link)
        info = tarfile.TarInfo("/abs/file")
        info.size = 1
        tar.addfile(info, io.BytesIO(b"x"))
    archive = tmp_path / "a.tgz"
    archive.write_bytes(buf.getvalue())
    _unpack(archive, tmp_path / "out")
    assert not [f for f in (tmp_path / "out").rglob("*") if f.is_file()]  # no link target, no absolute path


def test_a_server_that_cannot_start_is_a_note_not_a_crash(tmp_path: Path) -> None:
    from vibesecure.l1.resolve.tsserver import ask_definitions

    (tmp_path / "a.ts").write_text("foo();\n", encoding="utf-8")
    answers = ask_definitions(tmp_path / "no-such-server.exe", tmp_path, {"a.ts": "foo();\n"}, [Query("a.ts", 0, 0)])
    assert answers.locations == {} and answers.failures and "stopped" in answers.failures[0]


def test_answers_are_keyed_to_the_questions_as_asked_even_though_they_are_sent_in_file_order(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from vibesecure.l1.resolve import tsserver

    seen: list[Query] = []

    async def fake_run(exe: Path, root: Path, texts: dict[str, str], queries: list[Query], out: ServerAnswers) -> None:
        seen.extend(queries)
        out.version = "x"
        out.locations = {i: [Location("src/service.ts", q.line, 0)] for i, q in enumerate(queries)}

    monkeypatch.setattr(tsserver, "_run", fake_run)
    asked = [Query("b.ts", 7, 0), Query("a.ts", 3, 0), Query("a.ts", 1, 0)]
    out = tsserver.ask_definitions(tmp_path / "x", tmp_path, {}, asked)
    assert [(q.file, q.line) for q in seen] == [("a.ts", 1), ("a.ts", 3), ("b.ts", 7)]  # file order for the server
    assert {i: locs[0].line for i, locs in out.locations.items()} == {0: 7, 1: 3, 2: 1}  # but answers belong to the original indexes


def test_a_server_that_never_answers_is_ended_and_the_scan_goes_on(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A stand-in process that stays silent (no server is downloaded): the wait for it used to never end."""
    import sys
    import time

    from pygls.lsp.client import LanguageClient

    import vibesecure.l1.resolve.tsserver as tsserver

    started: list[Any] = []
    real_start = LanguageClient.start_io

    async def silent(self: Any, cmd: str, *args: str, **kwargs: Any) -> None:
        await real_start(self, sys.executable, "-c", "import time; time.sleep(600)", **kwargs)
        started.append(self._server)

    monkeypatch.setattr(LanguageClient, "start_io", silent)
    monkeypatch.setattr(tsserver, "INIT_TIMEOUT", 1.0)
    monkeypatch.setattr(tsserver, "STOP_TIMEOUT", 1.0)
    began = time.monotonic()
    answers = tsserver.ask_definitions(tmp_path / "x", tmp_path, {"a.ts": "foo();\n"}, [Query("a.ts", 0, 0)])
    assert time.monotonic() - began < 30 and answers.locations == {} and any("typescript server stopped" in f for f in answers.failures)
    assert started and started[0].returncode is not None  # the process was ended, not left behind
