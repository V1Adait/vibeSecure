"""Declared dependencies, read from manifests and lockfiles (text only; nothing is resolved or run).

Direct dependencies come from manifests (pyproject.toml, requirements*.txt, package.json). Lockfiles
add resolved versions and the transitive set. yarn.lock is not read yet.
"""

import json
import re
import tomllib
from pathlib import Path, PurePosixPath
from typing import Any, Literal

import yaml

from vibesecure.schema.evidence import Frozen

Ecosystem = Literal["pypi", "npm"]
Scope = Literal["prod", "dev", "optional"]

_PEP508_NAME = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)")
_DEV_WORDS = ("dev", "test", "lint", "doc", "type", "ci", "build", "bench", "example")


class Declared(Frozen):
    ecosystem: Ecosystem
    name: str  # normalised (PEP 503 for PyPI)
    display: str
    spec: str | None  # the constraint as written ("^1.2", ">=3.24")
    version: str | None  # the resolved version, from a lockfile
    scope: Scope
    direct: bool
    source: str  # manifest or lockfile path, repo-relative


def normalise_pypi(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def _scope_for_group(group: str) -> Scope:
    return "dev" if any(w in group.lower() for w in _DEV_WORDS) else "optional"


def _pep508(line: str) -> tuple[str, str | None] | None:
    line = line.split("#", 1)[0].split(";", 1)[0].strip()
    match = _PEP508_NAME.match(line)
    if not match:
        return None
    name = match.group(1)
    rest = line[match.end() :].strip()
    rest = re.sub(r"^\[[^\]]*\]", "", rest).strip()  # extras
    return name, (rest or None)


def _py_decl(line: str, scope: Scope, source: str, direct: bool = True) -> Declared | None:
    parsed = _pep508(line)
    if parsed is None:
        return None
    name, spec = parsed
    return Declared(
        ecosystem="pypi", name=normalise_pypi(name), display=name, spec=spec, version=None,
        scope=scope, direct=direct, source=source,
    )  # fmt: skip


def parse_pyproject(text: str, source: str) -> list[Declared]:
    data = tomllib.loads(text)
    out: list[Declared] = []
    project = data.get("project", {})
    for dep in project.get("dependencies", []) or []:
        if (d := _py_decl(str(dep), "prod", source)) is not None:
            out.append(d)
    for group, deps in (project.get("optional-dependencies", {}) or {}).items():
        for dep in deps:
            if (d := _py_decl(str(dep), _scope_for_group(group), source)) is not None:
                out.append(d)
    for group, deps in (data.get("dependency-groups", {}) or {}).items():
        for dep in deps:
            if isinstance(dep, str) and (d := _py_decl(dep, _scope_for_group(group), source)):
                out.append(d)
    uv = data.get("tool", {}).get("uv", {})
    for dep in uv.get("dev-dependencies", []) or []:
        if (d := _py_decl(str(dep), "dev", source)) is not None:
            out.append(d)
    poetry = data.get("tool", {}).get("poetry", {})

    def poetry_deps(table: dict[str, Any], scope: Scope) -> None:
        for name, spec in (table or {}).items():
            if name.lower() == "python":
                continue
            text_spec = spec if isinstance(spec, str) else (spec.get("version") if isinstance(spec, dict) else None)
            if text_spec is None and isinstance(spec, dict):  # not from the registry: say where it comes from
                text_spec = next((f"{kind}:{spec[kind]}" for kind in ("git", "path", "url") if kind in spec), None)
                text_spec = "git+" + text_spec[4:] if text_spec and text_spec.startswith("git:") else text_spec
            out.append(
                Declared(ecosystem="pypi", name=normalise_pypi(name), display=name,
                         spec=text_spec, version=None, scope=scope, direct=True, source=source)  # fmt: skip
            )

    poetry_deps(poetry.get("dependencies", {}), "prod")
    poetry_deps(poetry.get("dev-dependencies", {}), "dev")
    for group, body in (poetry.get("group", {}) or {}).items():
        poetry_deps(body.get("dependencies", {}), _scope_for_group(group))
    return out


def parse_requirements(text: str, source: str) -> list[Declared]:
    scope: Scope = "dev" if any(w in PurePosixPath(source).name.lower() for w in _DEV_WORDS) else "prod"
    out: list[Declared] = []
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith(("#", "-", "git+", "http")):
            continue
        if (d := _py_decl(line, scope, source)) is not None:
            version = None
            if d.spec and d.spec.startswith("=="):
                version = d.spec[2:].strip()
            out.append(d.model_copy(update={"version": version}))
    return out


def parse_uv_lock(text: str, source: str) -> list[Declared]:
    data = tomllib.loads(text)
    packages = data.get("package", [])
    direct: dict[str, Scope] = {}
    for pkg in packages:
        src = pkg.get("source", {})
        if "editable" in src or "virtual" in src:
            for dep in pkg.get("dependencies", []) or []:
                direct.setdefault(normalise_pypi(dep["name"]), "prod")
            for group, deps in (pkg.get("dev-dependencies", {}) or {}).items():
                for dep in deps:
                    direct.setdefault(normalise_pypi(dep["name"]), _scope_for_group(group))
            for group, deps in (pkg.get("optional-dependencies", {}) or {}).items():
                for dep in deps:
                    direct.setdefault(normalise_pypi(dep["name"]), _scope_for_group(group))
    out: list[Declared] = []
    for pkg in packages:
        src = pkg.get("source", {})
        if "editable" in src or "virtual" in src:
            continue  # the project itself
        name = normalise_pypi(pkg["name"])
        out.append(
            Declared(ecosystem="pypi", name=name, display=pkg["name"], spec=None,
                     version=pkg.get("version"), scope=direct.get(name, "prod"),
                     direct=name in direct, source=source)  # fmt: skip
        )
    return out


def parse_poetry_lock(text: str, source: str) -> list[Declared]:
    data = tomllib.loads(text)
    return [
        Declared(ecosystem="pypi", name=normalise_pypi(p["name"]), display=p["name"], spec=None,
                 version=p.get("version"), scope="dev" if p.get("category") == "dev" else "prod",
                 direct=False, source=source)  # fmt: skip
        for p in data.get("package", [])
    ]


def parse_pipfile_lock(text: str, source: str) -> list[Declared]:
    data = json.loads(text)
    out: list[Declared] = []
    for section, scope in (("default", "prod"), ("develop", "dev")):
        for name, body in (data.get(section, {}) or {}).items():
            version = str(body.get("version", "")).lstrip("=") or None
            out.append(
                Declared(ecosystem="pypi", name=normalise_pypi(name), display=name, spec=None,
                         version=version, scope=scope, direct=False, source=source)  # type: ignore[arg-type]  # fmt: skip
            )
    return out


def parse_package_json(text: str, source: str) -> list[Declared]:
    data = json.loads(text)
    out: list[Declared] = []
    for section, scope in (
        ("dependencies", "prod"), ("devDependencies", "dev"),
        ("peerDependencies", "optional"), ("optionalDependencies", "optional"),
    ):  # fmt: skip
        for name, spec in (data.get(section, {}) or {}).items():
            out.append(
                Declared(ecosystem="npm", name=name, display=name, spec=str(spec), version=None,
                         scope=scope, direct=True, source=source)  # type: ignore[arg-type]  # fmt: skip
            )
    return out


def parse_package_lock(text: str, source: str) -> list[Declared]:
    data = json.loads(text)
    out: list[Declared] = []
    packages = data.get("packages")
    if isinstance(packages, dict):
        for path, body in packages.items():
            if not path or "node_modules/" not in path:
                continue
            name = path.rsplit("node_modules/", 1)[1]
            out.append(
                Declared(ecosystem="npm", name=name, display=name, spec=None,
                         version=body.get("version"), scope="dev" if body.get("dev") else "prod",
                         direct=False, source=source)  # fmt: skip
            )
    else:  # lockfileVersion 1
        for name, body in (data.get("dependencies", {}) or {}).items():
            out.append(
                Declared(ecosystem="npm", name=name, display=name, spec=None,
                         version=body.get("version"), scope="dev" if body.get("dev") else "prod",
                         direct=False, source=source)  # fmt: skip
            )
    return out


_PNPM_KEY = re.compile(r"^/?((?:@[^/@]+/)?[^/@]+)@(\d[^()]*)")


def parse_pnpm_lock(text: str, source: str) -> list[Declared]:
    data = yaml.safe_load(text) or {}
    out: list[Declared] = []
    for key in list((data.get("packages") or {}).keys()) + list((data.get("snapshots") or {}).keys()):
        match = _PNPM_KEY.match(str(key))
        if match:
            out.append(
                Declared(ecosystem="npm", name=match.group(1), display=match.group(1), spec=None,
                         version=match.group(2), scope="prod", direct=False, source=source)  # fmt: skip
            )
    return out


_PARSERS = {
    "pyproject.toml": parse_pyproject,
    "uv.lock": parse_uv_lock,
    "poetry.lock": parse_poetry_lock,
    "pipfile.lock": parse_pipfile_lock,
    "package.json": parse_package_json,
    "package-lock.json": parse_package_lock,
    "npm-shrinkwrap.json": parse_package_lock,
    "pnpm-lock.yaml": parse_pnpm_lock,
}


def is_manifest(path: str) -> bool:
    name = PurePosixPath(path).name.lower()
    return name in _PARSERS or (name.startswith("requirements") and name.endswith(".txt"))


def read_declared(root: Path, files: list[str]) -> tuple[list[Declared], list[str]]:
    """Declared packages across every manifest, plus a warning per file that could not be read."""
    out: list[Declared] = []
    warnings: list[str] = []
    for rel in files:
        if not is_manifest(rel):
            continue
        name = PurePosixPath(rel).name.lower()
        parser = _PARSERS.get(name, parse_requirements)
        try:
            text = (root / rel).read_text(encoding="utf-8", errors="replace")
            out.extend(parser(text, rel))
        except (OSError, ValueError, KeyError, TypeError, tomllib.TOMLDecodeError, yaml.YAMLError) as exc:
            warnings.append(f"{rel}: could not be read ({type(exc).__name__})")
    return out, warnings
