"""Stage A of L1: what does this repo declare, import and actually use?

Output is the inventory every later stage works from. Nothing here knows which packages are "AI"
packages: a package is just a name with a state (used, imported but unused, type-only, declared
only, ...) and the exact places it is used. What a package *does* is decided in classify.py.
"""

import json
import os
import re
import sys
from collections import Counter, defaultdict
from concurrent.futures import ProcessPoolExecutor
from enum import StrEnum
from pathlib import Path, PurePosixPath
from typing import Literal

from tree_sitter import Node

from vibesecure.cache.content_hash_cache import ContentHashCache, hash_bytes
from vibesecure.l0.coverage import classify, package_bin_files
from vibesecure.l1.imports import RawImport, extract_imports
from vibesecure.l1.installed import InstalledPackage, module_map, read_installed
from vibesecure.l1.notebooks import NOTEBOOK_SUFFIX, notebook_python
from vibesecure.l1.manifests import Declared, Ecosystem, normalise_pypi, read_declared
from vibesecure.l1.parse import JS_FAMILY, ParsedFile, language_for, parse_source, walk
from vibesecure.l1.usage import UseSite, extract_uses
from vibesecure.schema.evidence import Frozen

ANALYSIS_VERSION = "2"
MAX_FILE_BYTES = 1_000_000
MINIFIED_LINE = 5_000  # no hand-written line is this long
MINIFIED_AVERAGE = 300


def looks_generated(data: bytes) -> bool:
    """Minified or bundled code committed as source (`zxcvbn.js`, `libphonenumber.min.js`): one
    very long line, or long lines throughout. It is a copied library, not the app's own code."""
    if len(data) < 2_000:
        return False
    lines = data.split(b"\n")
    return max(len(x) for x in lines) > MINIFIED_LINE or len(data) / len(lines) > MINIFIED_AVERAGE


_STRING_VALUE = re.compile(r"^[A-Za-z0-9_.:/@\-]{3,64}$")

NODE_BUILTINS = frozenset(
    """assert async_hooks buffer child_process cluster console constants crypto dgram diagnostics_channel
    dns domain events fs http http2 https inspector module net os path perf_hooks process punycode
    querystring readline repl stream string_decoder sys timers tls trace_events tty url util v8 vm
    wasi worker_threads zlib test""".split()
)  # fmt: skip


class StringSite(Frozen):
    """A string literal shaped like a package or module name, where it is, and the call it is an
    argument of (`init_chat_model("openai:gpt-4")`), so a "loaded by name" hint can be quoted."""

    value: str
    line: int
    start_byte: int
    callee: str | None = None


class FileAnalysis(Frozen):
    file: str
    language: str
    imports: list[RawImport]
    uses: list[UseSite]
    strings: list[StringSite]
    has_syntax_errors: bool = False


MAX_STRING_VALUES = 3000
MAX_SITES_PER_VALUE = 3


def _call_of(node: Node) -> Node | None:
    """The call a string literal is an argument of (positionally or as a keyword), else None."""
    parent = node.parent
    if parent is not None and parent.type in ("keyword_argument", "pair"):
        parent = parent.parent
    if parent is not None and parent.type in ("argument_list", "arguments"):
        return parent.parent
    return None


def _string_sites(pf: ParsedFile) -> list[StringSite]:
    sites: dict[str, list[StringSite]] = defaultdict(list)
    for node in walk(pf.root):
        if node.type not in ("string", "string_fragment", "string_content"):
            continue
        if node.parent is not None and node.parent.type == "string":
            continue  # the enclosing string is the one counted
        raw = pf.text(node).strip()
        raw = re.sub(r"^[rbfuRBFU]{0,3}(\"\"\"|'''|\"|')", "", raw)
        raw = re.sub(r"(\"\"\"|'''|\"|')$", "", raw)
        if not _STRING_VALUE.match(raw) or len(sites[raw]) >= MAX_SITES_PER_VALUE:
            continue
        call = _call_of(node)
        function = call.child_by_field_name("function") if call is not None else None
        sites[raw].append(
            StringSite(
                value=raw, line=node.start_point[0] + 1, start_byte=node.start_byte,
                callee=pf.text(function).strip()[:60] if function is not None else None,
            )
        )  # fmt: skip
    ordered = sorted(sites)[:MAX_STRING_VALUES]
    return [site for value in ordered for site in sites[value]]


def analyse_file(path: str, source: bytes, language: str | None = None) -> FileAnalysis | None:
    pf = parse_source(path, source, language)
    if pf is None:
        return None
    imports = extract_imports(pf)
    uses = extract_uses(pf, imports)
    return FileAnalysis(
        file=path, language=pf.language, imports=imports, uses=uses, strings=_string_sites(pf),
        has_syntax_errors=pf.has_errors,
    )  # fmt: skip


def analyse_notebook(path: str, data: bytes) -> FileAnalysis | None:
    """Imports and use sites from a notebook's Python cells. The Python is a derived text, not the
    file's bytes, so every position is file-level (line 1, no span) rather than one that points at
    nothing; the call graph and flow stages do not read notebooks."""
    python = notebook_python(data)
    if python is None:
        return None
    fa = analyse_file(path, python, "python")
    if fa is None:
        return None
    where = {"start_line": 1, "end_line": 1, "start_byte": 0, "end_byte": 0}
    return fa.model_copy(
        update={
            "imports": [i.model_copy(update=where) for i in fa.imports],
            "uses": [u.model_copy(update=where) for u in fa.uses],
            "strings": [x.model_copy(update={"line": 1, "start_byte": 0}) for x in fa.strings],
        }
    )


# --------------------------------------------------------------------------------- resolution

Origin = Literal["third_party", "in_repo", "stdlib", "unresolved"]


class ResolvedImport(Frozen):
    imp: RawImport
    index: int  # position in the file's import list: UseSite.binding refers to it
    origin: Origin
    ecosystem: Ecosystem | None = None
    package: str | None = None
    inferred: bool = False  # the package name is a guess (no metadata mapped the module to it)


class PackageState(StrEnum):
    USED = "used"
    TYPE_ONLY = "type_only"
    IMPORTED_UNUSED = "imported_unused"
    IMPORTED_FOR_EFFECT = "imported_for_effect"  # side-effect import, star import or re-export
    DECLARED_ONLY = "declared_only"


class DeclaredRef(Frozen):
    source: str
    scope: str
    spec: str | None
    direct: bool


class PackageRecord(Frozen):
    ecosystem: Ecosystem
    name: str
    display: str
    versions: list[str] = []
    declared: list[DeclaredRef] = []
    undeclared: bool = False  # imported, but in no manifest or lockfile we read
    installed: bool = False
    state: PackageState
    import_files: list[str] = []
    test_only: bool = False
    use_count: int = 0
    use_kinds: dict[str, int] = {}
    possibly_dynamic: bool = False
    dynamic_hints: list[str] = []
    inferred_name: bool = False

    @property
    def key(self) -> str:
        return f"{self.ecosystem}:{self.name}"


class Inventory(Frozen):
    packages: list[PackageRecord]
    imports: list[ResolvedImport]
    uses: list[UseSite]
    files_analysed: int
    syntax_error_files: list[str] = []
    unresolved_dynamic_imports: list[str] = []
    notebook_files: list[str] = []  # read for imports and use sites only
    warnings: list[str] = []

    def package(self, key: str) -> PackageRecord | None:
        return next((p for p in self.packages if p.key == key), None)


def is_test_path(path: str) -> bool:
    p = PurePosixPath(path)
    parts = {x.lower() for x in p.parts[:-1]}
    name = p.name.lower()
    return bool(
        parts & {"test", "tests", "__tests__", "spec", "specs", "e2e", "fixtures"}
        or name.startswith("test_") or name.endswith(("_test.py", ".test.ts", ".test.tsx", ".test.js", ".spec.ts", ".spec.js", ".spec.tsx"))
        or name == "conftest.py"
    )  # fmt: skip


def _strip_json_comments(text: str) -> str:
    """Drop // and /* */ comments and trailing commas from tsconfig-style JSON.

    String-aware: "@/*" contains /* but is not a comment, so a regex is not enough.
    """
    out: list[str] = []
    i, n = 0, len(text)
    in_string = False
    while i < n:
        ch = text[i]
        if in_string:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(text[i + 1])
                i += 1
            elif ch == '"':
                in_string = False
        elif ch == '"':
            in_string = True
            out.append(ch)
        elif text.startswith("//", i):
            while i < n and text[i] != "\n":
                i += 1
            continue
        elif text.startswith("/*", i):
            end = text.find("*/", i + 2)
            i = n if end == -1 else end + 2
            continue
        else:
            out.append(ch)
        i += 1
    return re.sub(r",(\s*[}\]])", lambda m: m.group(1), "".join(out))


def _ts_aliases(root: Path, files: list[str]) -> tuple[list[str], list[str]]:
    """(alias prefixes, baseUrl directories) from tsconfig/jsconfig files."""
    prefixes: list[str] = []
    bases: list[str] = []
    for rel in files:
        name = PurePosixPath(rel).name.lower()
        if not (name.startswith(("tsconfig", "jsconfig")) and name.endswith(".json")):
            continue
        try:
            data = json.loads(_strip_json_comments((root / rel).read_text(encoding="utf-8", errors="replace")))
        except (OSError, ValueError):
            continue
        options = (data or {}).get("compilerOptions", {}) if isinstance(data, dict) else {}
        for key in (options.get("paths") or {}):
            prefixes.append(str(key).rstrip("*"))
        if options.get("baseUrl"):
            base = (PurePosixPath(rel).parent / str(options["baseUrl"])).as_posix()
            bases.append(base.removeprefix("./"))
    return sorted(set(p for p in prefixes if p)), sorted(set(bases))


def _python_local_modules(files: list[str]) -> set[str]:
    local: set[str] = set()
    for rel in files:
        if not rel.endswith((".py", ".pyi")) or classify(rel)[0] == "vendored":
            continue
        p = PurePosixPath(rel)
        local.add(p.stem)
        local.update(p.parts[:-1])
    return local


class _Resolver:
    def __init__(self, root: Path, files: list[str], declared: list[Declared], installed: list[InstalledPackage]):
        self.local_py = _python_local_modules(files)
        self.installed_modules = module_map(installed)
        self.declared_py = {d.name for d in declared if d.ecosystem == "pypi"}
        self.declared_py_flat = {n.replace("-", ""): n for n in self.declared_py}
        self.aliases, self.bases = _ts_aliases(root, files)
        self.file_set = set(files)

    def python(self, imp: RawImport) -> tuple[Origin, str | None, bool]:
        if imp.relative:
            return "in_repo", None, False
        top = imp.specifier.split(".")[0]
        if not top:
            return "unresolved", None, False
        if top in self.local_py:
            return "in_repo", None, False
        if top in sys.stdlib_module_names:
            return "stdlib", None, False
        dists = self.installed_modules.get(top)
        if dists:
            declared = [d for d in dists if d in self.declared_py]
            return "third_party", (declared or sorted(dists))[0], False
        flat = top.replace("_", "").replace("-", "").lower()
        if flat in self.declared_py_flat:
            return "third_party", self.declared_py_flat[flat], False
        return "third_party", normalise_pypi(top), True

    def javascript(self, imp: RawImport) -> tuple[Origin, str | None, bool]:
        spec = imp.specifier
        if not spec:
            return "unresolved", None, False
        if spec.startswith((".", "/")):
            return "in_repo", None, False
        if spec.startswith("node:") or spec.split("/")[0] in NODE_BUILTINS:
            return "stdlib", None, False
        if any(spec.startswith(a) for a in self.aliases):
            return "in_repo", None, False
        for base in self.bases:
            candidate = f"{base}/{spec}".removeprefix("/")
            if any(f.startswith(candidate) and f[len(candidate) : len(candidate) + 1] in (".", "/") for f in self.file_set):
                return "in_repo", None, False
        parts = spec.split("/")
        name = "/".join(parts[:2]) if spec.startswith("@") and len(parts) > 1 else parts[0]
        return "third_party", name, False


def _resolve_all(resolver: _Resolver, analyses: list[FileAnalysis]) -> list[ResolvedImport]:
    out: list[ResolvedImport] = []
    for fa in analyses:
        for index, imp in enumerate(fa.imports):
            if imp.language == "python":
                origin, package, inferred = resolver.python(imp)
                eco: Ecosystem | None = "pypi"
            elif imp.language in JS_FAMILY:
                origin, package, inferred = resolver.javascript(imp)
                eco = "npm"
            else:
                continue
            out.append(
                ResolvedImport(
                    imp=imp, index=index, origin=origin,
                    ecosystem=eco if origin == "third_party" else None,
                    package=package, inferred=inferred,
                )
            )  # fmt: skip
    return out


def add_uses(inventory: Inventory, extra: list[UseSite]) -> Inventory:
    """Use sites found later by the call graph, e.g. `deps.llm.astream(...)` where `llm` is a
    dataclass field annotated with an imported class. The syntax pass sees that import only in an
    annotation; the call is a real use, so the package becomes `used` and its calls can be quoted."""
    index = {(r.imp.file, r.index): f"{r.ecosystem}:{r.package}" for r in inventory.imports if r.package and r.ecosystem}
    have = {(u.file, u.start_byte) for u in inventory.uses}
    new = [u for u in extra if (u.file, u.start_byte) not in have and (u.file, u.binding) in index]
    if not new:
        return inventory
    added = Counter(index[(u.file, u.binding)] for u in new)
    packages = []
    for p in inventory.packages:
        n = added.get(p.key, 0)
        if n:
            kinds = dict(p.use_kinds)
            kinds["call"] = kinds.get("call", 0) + n
            p = p.model_copy(update={"state": PackageState.USED, "use_count": p.use_count + n, "use_kinds": kinds})
        packages.append(p)
    uses = sorted([*inventory.uses, *new], key=lambda u: (u.file, u.start_byte, u.via))
    return inventory.model_copy(update={"packages": packages, "uses": uses})


# ------------------------------------------------------------------------------- dynamic loading


def _site_files(fa: FileAnalysis) -> list[tuple[str, StringSite]]:
    return [] if is_test_path(fa.file) else [(fa.file, site) for site in fa.strings]


def _provider_tokens(candidates: set[str]) -> set[str]:
    """`openai` for `langchain-openai` and `@ai-sdk/openai`: how a provider is named in a config
    string such as "openai:gpt-4", which a package that adapts a provider does not repeat."""
    tokens: set[str] = set()
    for cand in candidates:
        tail = re.split(r"[-_/]", cand)[-1]
        if len(tail) >= 4 and tail != cand:
            tokens.add(tail)
    return tokens


def _head(value: str) -> str | None:
    """`openai` in "openai:gpt-4" or "openai/gpt-4": what stands before the first `:` or `/`."""
    return re.split(r"[:/]", value, maxsplit=1)[0] if re.search(r"[:/]", value) and not value.startswith("@") else None


class StringIndex:
    """The repo's string literals, looked up by their whole value and by their provider head.

    Built once for the scan. Each package then looks up its own few names here, where it used to read every string in
    the repo again (packages times strings: minutes on a large repo)."""

    def __init__(self, string_sites: list[tuple[str, StringSite]]) -> None:
        self.by_value: dict[str, list[tuple[str, StringSite, str | None]]] = defaultdict(list)
        self.by_head: dict[str, list[tuple[str, StringSite]]] = defaultdict(list)
        for file, site in string_sites:
            if "://" in site.value:
                continue  # a URL, not a provider string
            head = _head(site.value)
            self.by_value[site.value].append((file, site, head))
            if head is not None:
                self.by_head[head].append((file, site))


def dynamic_evidence(
    name: str,
    modules: list[str],
    strings: StringIndex,
    loads: list[RawImport],
) -> list[str]:
    """Why a package nothing imports may still be loaded by name, each reason with its place.

    Three kinds count: a dynamic load (`importlib.import_module(f"x_{n}")`, `require("p-" + n)`,
    `import(`@s/${n}`)`) whose literal start fits the package's name; a string of the form
    `provider:model` or `provider/model` naming it; and an exact name given as an argument to a
    call. A bare string that merely equals the name counts only when the repo also loads modules
    by a name it cannot read, since otherwise it is as likely a label or a comment.
    """
    candidates = {name, name.replace("-", "_"), name.replace("-", ""), *modules}
    providers = _provider_tokens(candidates)
    hints: list[str] = []
    for load in loads:
        if load.prefix and len(load.prefix) >= 3:
            fit = next((c for c in sorted(candidates) if c.startswith(load.prefix)), None)
            if fit is not None:
                hints.append(
                    f"{load.file}:{load.start_line}: loads a module by a computed name ({load.argument}) "
                    f"that starts '{load.prefix}', and '{fit}' fits"
                )
    unreadable_loader = any(not load.specifier and not load.prefix for load in loads)
    named = candidates | providers
    for token in named:
        for file, site in strings.by_head.get(token, ()):
            hints.append(f"{file}:{site.line}: the string '{site.value}' names the package as a provider")
    for value in candidates:
        for file, site, head in strings.by_value.get(value, ()):
            if head is not None and head in named:
                continue  # already counted above, as a provider string
            if site.callee:
                hints.append(f"{file}:{site.line}: the string '{value}' is passed to {site.callee}(...)")
            elif unreadable_loader:
                hints.append(f"{file}:{site.line}: the string '{value}' names the package and the repo loads modules by a name it cannot read")
    return sorted(dict.fromkeys(hints))


# --------------------------------------------------------------------------------------- build

# Reading one file's imports and use sites is pure computation on that file alone, and on a first scan of a large repo
# it is most of the map's time when done one file after another. Below this many files to analyse, starting worker
# processes costs more than it saves.
PARALLEL_MIN_FILES = 200
MAX_WORKERS = 8


def _at(analysis: FileAnalysis, rel: str) -> FileAnalysis:
    """A cached analysis as it reads for the file `rel`. The cache is keyed by content, so the entry may have been made
    from another file with the same bytes (a copy, a renamed file): its imports and uses name that file, and must name
    this one, or they are attributed to the wrong file."""
    if analysis.file == rel:
        return analysis
    return analysis.model_copy(update={
        "file": rel,
        "imports": [i.model_copy(update={"file": rel}) for i in analysis.imports],
        "uses": [u.model_copy(update={"file": rel}) for u in analysis.uses],
    })  # fmt: skip


def _analyse_job(job: tuple[str, bytes, bool]) -> str | None:
    """One file's analysis as JSON (what the cache stores), so it can cross a process boundary."""
    rel, source, is_notebook = job
    analysis = analyse_notebook(rel, source) if is_notebook else analyse_file(rel, source)
    return None if analysis is None else analysis.model_dump_json()


def _analyse_all(jobs: list[tuple[str, bytes, bool]]) -> list[str | None]:
    """Every job's result, in the order given. Worker processes when there is enough work for them; in this process
    otherwise, and whenever worker processes cannot be started or one dies (the result is the same, only slower)."""
    workers = min(MAX_WORKERS, (os.cpu_count() or 1) - 1)
    if len(jobs) >= PARALLEL_MIN_FILES and workers >= 2:
        try:
            with ProcessPoolExecutor(max_workers=workers) as pool:
                return list(pool.map(_analyse_job, jobs, chunksize=8))
        except Exception:  # noqa: BLE001  (a broken pool, no permission to start processes, a host that forbids them)
            pass
    return [_analyse_job(job) for job in jobs]



def build_inventory(
    root: Path,
    files: list[str],
    cache: ContentHashCache | None = None,
) -> Inventory:
    warnings: list[str] = []
    analyses: list[FileAnalysis] = []
    syntax_errors: list[str] = []
    notebooks: list[str] = []
    kept = package_bin_files(root, files)
    # First every file is read and looked up in the cache; the ones not in it are then analysed together (in worker
    # processes when there are many); last, results and warnings are put together in file order, so the outcome does
    # not depend on how the work was shared out.
    entries: list[tuple[str, bool, str | FileAnalysis | int]] = []  # (file, is a notebook, a warning | a cached analysis | a job number)
    jobs: list[tuple[str, bytes, bool]] = []
    digests: list[str] = []
    for rel in files:
        is_notebook = rel.casefold().endswith(NOTEBOOK_SUFFIX)
        if (language_for(rel) is None and not is_notebook) or classify(rel, kept)[0] == "vendored":
            continue
        try:
            source = (root / rel).read_bytes()
        except OSError as exc:
            entries.append((rel, is_notebook, f"{rel}: unreadable ({exc.__class__.__name__})"))
            continue
        if len(source) > MAX_FILE_BYTES:
            entries.append((rel, is_notebook, f"{rel}: skipped, larger than {MAX_FILE_BYTES // 1000} KB (minified or generated?)"))
            continue
        if looks_generated(source):
            entries.append((rel, is_notebook, f"{rel}: skipped, minified or bundled code"))
            continue
        digest = hash_bytes(source)
        hit = cache.get(digest, "inventory-file", ANALYSIS_VERSION) if cache is not None else None
        if hit is not None:
            entries.append((rel, is_notebook, _at(FileAnalysis.model_validate_json(hit), rel)))
            continue
        entries.append((rel, is_notebook, len(jobs)))
        jobs.append((rel, source, is_notebook))
        digests.append(digest)
    results = _analyse_all(jobs)
    if cache is not None:
        cache.put_many([(digest, "inventory-file", ANALYSIS_VERSION, payload) for digest, payload in zip(digests, results, strict=True) if payload is not None])
    for rel, is_notebook, entry in entries:
        if isinstance(entry, str):
            warnings.append(entry)
            continue
        analysis: FileAnalysis | None
        if isinstance(entry, int):
            done = results[entry]
            analysis = FileAnalysis.model_validate_json(done) if done is not None else None
            if is_notebook and analysis is None:
                warnings.append(f"{rel}: notebook not read (not a Python notebook, or not valid notebook JSON)")
        else:
            analysis = entry
        if analysis is None:
            continue
        if analysis.has_syntax_errors:
            syntax_errors.append(rel)
        if is_notebook:
            notebooks.append(rel)
        analyses.append(analysis)

    non_vendored = [f for f in files if classify(f, kept)[0] != "vendored"]
    declared, decl_warnings = read_declared(root, non_vendored)
    warnings += decl_warnings
    installed = read_installed(root, files)
    resolver = _Resolver(root, files, declared, installed)
    resolved = _resolve_all(resolver, analyses)

    by_file_uses = {fa.file: fa.uses for fa in analyses}
    all_uses = [u for fa in analyses for u in fa.uses]
    string_sites = StringIndex([site for fa in analyses for site in _site_files(fa)])
    loads = [r.imp for r in resolved if r.imp.form == "dynamic" and not is_test_path(r.imp.file)]

    # Group bindings and declarations per package.
    bindings_by_pkg: dict[str, list[ResolvedImport]] = defaultdict(list)
    for r in resolved:
        if r.origin == "third_party" and r.package and r.ecosystem:
            bindings_by_pkg[f"{r.ecosystem}:{r.package}"].append(r)
    declared_by_pkg: dict[str, list[Declared]] = defaultdict(list)
    for d in declared:
        declared_by_pkg[f"{d.ecosystem}:{d.name}"].append(d)
    installed_by_pkg = {f"{i.ecosystem}:{i.name}": i for i in installed}

    unresolved_dynamic = sorted(
        f"{r.imp.file}:{r.imp.start_line}"
        for r in resolved
        if r.imp.form == "dynamic" and r.origin == "unresolved"
    )

    records: list[PackageRecord] = []
    keys = set(bindings_by_pkg) | {k for k, ds in declared_by_pkg.items() if any(d.direct for d in ds)}
    for key in sorted(keys):
        eco_str, name = key.split(":", 1)
        eco: Ecosystem = "pypi" if eco_str == "pypi" else "npm"
        binds = bindings_by_pkg.get(key, [])
        decls = declared_by_pkg.get(key, [])
        inst = installed_by_pkg.get(key)
        kinds: Counter[str] = Counter()
        value_uses = 0
        for b in binds:
            for u in by_file_uses.get(b.imp.file, []):
                if u.binding == b.index:
                    kinds[u.kind] += 1
                    if u.kind != "annotation" and not b.imp.type_only:
                        value_uses += 1
        import_files = sorted({b.imp.file for b in binds})
        effect = any(
            b.imp.form in ("side_effect", "star", "reexport")
            or (b.imp.local_name and PurePosixPath(b.imp.file).name == "__init__.py")
            or (b.imp.form == "dynamic")
            for b in binds
        )
        if not binds:
            state = PackageState.DECLARED_ONLY
        elif value_uses:
            state = PackageState.USED
        elif effect:
            state = PackageState.IMPORTED_FOR_EFFECT
        elif kinds.get("annotation") or all(b.imp.type_only for b in binds):
            state = PackageState.TYPE_ONLY
        else:
            state = PackageState.IMPORTED_UNUSED

        hints: list[str] = []
        if state in (PackageState.DECLARED_ONLY, PackageState.IMPORTED_UNUSED):
            hints = dynamic_evidence(name, inst.modules if inst is not None else [], string_sites, loads)
        versions = sorted({d.version for d in decls if d.version} | ({inst.version} if inst and inst.version else set()))
        records.append(
            PackageRecord(
                ecosystem=eco, name=name,
                display=(decls[0].display if decls else (inst.display if inst else name)),
                versions=versions,
                declared=[DeclaredRef(source=d.source, scope=d.scope, spec=d.spec, direct=d.direct) for d in decls],
                undeclared=not decls and bool(binds), installed=inst is not None, state=state,
                import_files=import_files,
                test_only=bool(import_files) and all(is_test_path(f) for f in import_files),
                use_count=sum(kinds.values()), use_kinds=dict(kinds),
                possibly_dynamic=bool(hints), dynamic_hints=hints[:5],
                inferred_name=bool(binds) and all(b.inferred for b in binds),
            )
        )  # fmt: skip

    return Inventory(
        packages=records, imports=resolved, uses=all_uses, files_analysed=len(analyses),
        syntax_error_files=sorted(syntax_errors), unresolved_dynamic_imports=unresolved_dynamic,
        notebook_files=sorted(notebooks),
        warnings=warnings,
    )  # fmt: skip
