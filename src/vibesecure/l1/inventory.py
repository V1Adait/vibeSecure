"""Stage A of L1: what does this repo declare, import and actually use?

Output is the inventory every later stage works from. Nothing here knows which packages are "AI"
packages: a package is just a name with a state (used, imported but unused, type-only, declared
only, ...) and the exact places it is used. What a package *does* is decided in classify.py.
"""

import json
import re
import sys
from collections import Counter, defaultdict
from enum import StrEnum
from pathlib import Path, PurePosixPath
from typing import Literal

from vibesecure.cache.content_hash_cache import ContentHashCache, hash_bytes
from vibesecure.l0.coverage import classify
from vibesecure.l1.imports import RawImport, extract_imports
from vibesecure.l1.installed import InstalledPackage, module_map, read_installed
from vibesecure.l1.manifests import Declared, Ecosystem, normalise_pypi, read_declared
from vibesecure.l1.parse import JS_FAMILY, language_for, parse_source, walk
from vibesecure.l1.usage import UseSite, extract_uses
from vibesecure.schema.evidence import Frozen

ANALYSIS_VERSION = "1"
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


class FileAnalysis(Frozen):
    file: str
    language: str
    imports: list[RawImport]
    uses: list[UseSite]
    strings: list[str]
    has_syntax_errors: bool = False


def _strings(pf_text_nodes: list[str]) -> list[str]:
    return sorted({s for s in pf_text_nodes if _STRING_VALUE.match(s)})[:3000]


def analyse_file(path: str, source: bytes) -> FileAnalysis | None:
    pf = parse_source(path, source)
    if pf is None:
        return None
    imports = extract_imports(pf)
    uses = extract_uses(pf, imports)
    texts: list[str] = []
    for node in walk(pf.root):
        if node.type in ("string", "string_fragment", "string_content"):
            raw = pf.text(node).strip()
            raw = re.sub(r"^[rbfuRBFU]{0,3}(\"\"\"|'''|\"|')", "", raw)
            raw = re.sub(r"(\"\"\"|'''|\"|')$", "", raw)
            texts.append(raw)
    return FileAnalysis(
        file=path, language=pf.language, imports=imports, uses=uses, strings=_strings(texts),
        has_syntax_errors=pf.has_errors,
    )  # fmt: skip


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


# --------------------------------------------------------------------------------------- build


def build_inventory(
    root: Path,
    files: list[str],
    cache: ContentHashCache | None = None,
) -> Inventory:
    warnings: list[str] = []
    analyses: list[FileAnalysis] = []
    syntax_errors: list[str] = []
    for rel in files:
        if language_for(rel) is None or classify(rel)[0] == "vendored":
            continue
        try:
            source = (root / rel).read_bytes()
        except OSError as exc:
            warnings.append(f"{rel}: unreadable ({exc.__class__.__name__})")
            continue
        if len(source) > MAX_FILE_BYTES:
            warnings.append(f"{rel}: skipped, larger than {MAX_FILE_BYTES // 1000} KB (minified or generated?)")
            continue
        if looks_generated(source):
            warnings.append(f"{rel}: skipped, minified or bundled code")
            continue
        digest = hash_bytes(source)
        analysis: FileAnalysis | None = None
        if cache is not None:
            hit = cache.get(digest, "inventory-file", ANALYSIS_VERSION)
            if hit is not None:
                analysis = FileAnalysis.model_validate_json(hit)
                analysis = analysis.model_copy(update={"file": rel})
        if analysis is None:
            analysis = analyse_file(rel, source)
            if analysis is not None and cache is not None:
                cache.put(digest, "inventory-file", ANALYSIS_VERSION, analysis.model_dump_json())
        if analysis is None:
            continue
        if analysis.has_syntax_errors:
            syntax_errors.append(rel)
        analyses.append(analysis)

    non_vendored = [f for f in files if classify(f)[0] != "vendored"]
    declared, decl_warnings = read_declared(root, non_vendored)
    warnings += decl_warnings
    installed = read_installed(root, files)
    resolver = _Resolver(root, files, declared, installed)
    resolved = _resolve_all(resolver, analyses)

    by_file_uses = {fa.file: fa.uses for fa in analyses}
    all_uses = [u for fa in analyses for u in fa.uses]
    strings = {s for fa in analyses for s in fa.strings}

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
            candidates = {name, name.replace("-", "_"), name.replace("-", "")}
            if inst is not None:
                candidates.update(inst.modules)
            for cand in sorted(candidates):
                if cand in strings or any(s.startswith(cand + ":") for s in strings):
                    hints.append(f"a string literal in the code names '{cand}'")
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
        warnings=warnings,
    )  # fmt: skip
