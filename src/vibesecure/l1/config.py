"""Stage E of L1: the configuration that shapes behaviour without being application code.

All deterministic, and values are never stored: environment variable and header names yes, what
they are set to no. Each reader produces graph nodes with exact evidence and returns plain
records, so it can be tested without a store.

Recognised formats are conventions of the ecosystem (an `.mcp.json`, a compose file, a workflow
under .github/workflows, an agent rules file), not a list of SDKs.
"""

import hashlib
import json
import re
from pathlib import Path, PurePosixPath
from typing import Any

import yaml

from vibesecure.l1.infra import IAC_SUFFIXES, ContainerDef, K8sSecret, is_dockerfile, looks_like_kubernetes, parse_dockerfile, parse_kubernetes
from vibesecure.schema.evidence import Frozen

_ENV_READ = [
    re.compile(r"""os\.environ\s*\[\s*['"]([A-Za-z_][A-Za-z0-9_]*)['"]\s*\]"""),
    re.compile(r"""os\.environ\.get\(\s*['"]([A-Za-z_][A-Za-z0-9_]*)['"]"""),
    re.compile(r"""os\.getenv\(\s*['"]([A-Za-z_][A-Za-z0-9_]*)['"]"""),
    re.compile(r"""process\.env\.([A-Za-z_][A-Za-z0-9_]*)"""),
    re.compile(r"""process\.env\[\s*['"]([A-Za-z_][A-Za-z0-9_]*)['"]\s*\]"""),
    re.compile(r"""import\.meta\.env\.([A-Za-z_][A-Za-z0-9_]*)"""),
]
_ENV_FILE_LINE = re.compile(r"^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=")
_SECRET_LIKE = re.compile(r"(KEY|TOKEN|SECRET|PASSWORD|PASSWD|CREDENTIAL|PRIVATE|AUTH|DSN|SERVICE_ROLE|BEARER)", re.IGNORECASE)
MAX_MANIFEST_CHARS = 1_000_000
_SOURCE_SUFFIXES = (".py", ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".mts", ".cts")

MCP_FILES = {".mcp.json", "mcp.json", "claude_desktop_config.json", "mcp_config.json"}
HARNESS_FILES = {
    "claude.md", "agents.md", "gemini.md", ".cursorrules", ".windsurfrules", ".clinerules",
    "copilot-instructions.md", "settings.json", "settings.local.json",
}  # fmt: skip


class EnvVar(Frozen):
    name: str
    secret_like: bool
    read_in: list[str]  # files reading it
    first_read_line: int
    first_read_file: str
    defined_in: list[str]  # .env-style files that declare the name (never the value)


class McpServerDef(Frozen):
    file: str
    name: str
    transport: str  # "stdio", "http" or "unknown"
    command: str | None  # the executable only, never its arguments
    arg_count: int
    url_host: str | None
    env_names: list[str]
    header_names: list[str]
    unpinned_package: bool  # npx/uvx/pipx running a package with no version pin


class HarnessFile(Frozen):
    file: str
    kind: str  # "agent_rules" or "agent_settings"
    size: int
    sha256: str
    hooks: list[str] = []  # commands registered to run on agent events (executable only)
    allow_rules: list[str] = []
    deny_rules: list[str] = []
    mentions_mcp: bool = False


class ComposeService(Frozen):
    file: str
    name: str
    image: str | None
    build: bool
    ports: list[str]
    privileged: bool
    network_mode: str | None
    user: str | None
    env_names: list[str]
    mounts_docker_socket: bool
    host_mounts: list[str]


class Workflow(Frozen):
    file: str
    name: str
    triggers: list[str]
    permissions: str  # "write-all", "read-all", "custom" or "default"
    secrets: list[str]
    third_party_actions: list[str]
    unpinned_actions: list[str]


class ConfigIngest(Frozen):
    env_vars: list[EnvVar] = []
    mcp_servers: list[McpServerDef] = []
    harness: list[HarnessFile] = []
    services: list[ComposeService] = []
    workflows: list[Workflow] = []
    deploy_targets: list[tuple[str, str]] = []  # (file, platform)
    containers: list[ContainerDef] = []  # from Dockerfiles and Kubernetes manifests
    k8s_secrets: list[K8sSecret] = []
    iac_files: list[str] = []  # Terraform, Bicep...: not read here (Trivy covers them)
    warnings: list[str] = []


# ------------------------------------------------------------------------------ environment


def read_env_vars(root: Path, files: list[str]) -> list[EnvVar]:
    reads: dict[str, dict[str, int]] = {}
    defined: dict[str, set[str]] = {}
    for rel in files:
        name = PurePosixPath(rel).name
        if name.startswith(".env") or name.endswith(".env") or name in ("env.example", "example.env"):
            try:
                text = (root / rel).read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            for line in text.splitlines():
                match = _ENV_FILE_LINE.match(line)
                if match and not line.lstrip().startswith("#"):
                    defined.setdefault(match.group(1), set()).add(rel)
        elif rel.endswith(_SOURCE_SUFFIXES):
            try:
                text = (root / rel).read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            for pattern in _ENV_READ:
                for m in pattern.finditer(text):
                    lineno = text.count("\n", 0, m.start()) + 1
                    reads.setdefault(m.group(1), {}).setdefault(rel, lineno)
    out: list[EnvVar] = []
    for var in sorted(set(reads) | set(defined)):
        where = reads.get(var, {})
        first_file = sorted(where)[0] if where else (sorted(defined[var])[0] if var in defined else "")
        out.append(
            EnvVar(
                name=var, secret_like=bool(_SECRET_LIKE.search(var)), read_in=sorted(where),
                first_read_line=where.get(first_file, 1), first_read_file=first_file,
                defined_in=sorted(defined.get(var, set())),
            )
        )  # fmt: skip
    return out


# ---------------------------------------------------------------------------------------- MCP

_RUNNERS = {"npx", "uvx", "pipx", "bunx", "pnpm", "dlx"}


def _unpinned(command: str | None, args: list[str]) -> bool:
    if command is None or PurePosixPath(command.replace("\\", "/")).name.lower().removesuffix(".cmd").removesuffix(".exe") not in _RUNNERS:
        return False
    for arg in args:
        if arg.startswith("-"):
            continue
        # `@scope/pkg@1.2.3` or `pkg==1.2.3` is pinned; `pkg` or `pkg@latest` is not.
        tail = arg[1:] if arg.startswith("@") else arg
        pinned = ("@" in tail and not tail.endswith("@latest")) or "==" in arg
        return not pinned
    return False


def parse_mcp(text: str, file: str) -> list[McpServerDef]:
    data = json.loads(text)
    servers = data.get("mcpServers") or data.get("servers") or data.get("mcp", {}).get("servers") or {}
    out: list[McpServerDef] = []
    if not isinstance(servers, dict):
        return out
    for name, body in servers.items():
        if not isinstance(body, dict):
            continue
        command = body.get("command") if isinstance(body.get("command"), str) else None
        args = [a for a in (body.get("args") or []) if isinstance(a, str)]
        url = body.get("url") or body.get("serverUrl")
        host = re.sub(r"^[a-z]+://", "", url).split("/")[0].split("@")[-1] if isinstance(url, str) else None
        transport = "stdio" if command else ("http" if url else "unknown")
        out.append(
            McpServerDef(
                file=file, name=str(name), transport=transport,
                command=PurePosixPath(command.replace("\\", "/")).name if command else None,
                arg_count=len(args), url_host=host,
                env_names=sorted((body.get("env") or {}).keys()) if isinstance(body.get("env"), dict) else [],
                header_names=sorted((body.get("headers") or {}).keys()) if isinstance(body.get("headers"), dict) else [],
                unpinned_package=_unpinned(command, args),
            )
        )  # fmt: skip
    return out


# ------------------------------------------------------------------------------------ harness


def _executable(command: str) -> str:
    first = command.strip().split()[0] if command.strip() else ""
    return PurePosixPath(first.replace("\\", "/")).name


def parse_harness(data: bytes, file: str) -> HarnessFile:
    name = PurePosixPath(file).name.lower()
    size, digest = len(data), hashlib.sha256(data).hexdigest()
    if name.endswith(".json"):
        hooks: list[str] = []
        allow: list[str] = []
        deny: list[str] = []
        try:
            doc = json.loads(data.decode("utf-8", errors="replace"))
        except ValueError:
            doc = {}
        if isinstance(doc, dict):
            for groups in (doc.get("hooks") or {}).values() if isinstance(doc.get("hooks"), dict) else []:
                for group in groups if isinstance(groups, list) else []:
                    for hook in (group.get("hooks") or []) if isinstance(group, dict) else []:
                        if isinstance(hook, dict) and isinstance(hook.get("command"), str):
                            hooks.append(_executable(hook["command"]))
            raw_perms = doc.get("permissions")
            perms: dict[str, Any] = raw_perms if isinstance(raw_perms, dict) else {}
            allow = [str(x)[:80] for x in perms.get("allow", [])][:50] if isinstance(perms.get("allow"), list) else []
            deny = [str(x)[:80] for x in perms.get("deny", [])][:50] if isinstance(perms.get("deny"), list) else []
        return HarnessFile(file=file, kind="agent_settings", size=size, sha256=digest, hooks=sorted(set(hooks)), allow_rules=allow, deny_rules=deny)
    text = data.decode("utf-8", errors="replace").lower()
    return HarnessFile(file=file, kind="agent_rules", size=size, sha256=digest, mentions_mcp="mcp" in text)


def is_harness_path(rel: str) -> bool:
    p = PurePosixPath(rel)
    name = p.name.lower()
    parts = [x.lower() for x in p.parts]
    if name in ("claude.md", "agents.md", "gemini.md", ".cursorrules", ".windsurfrules", ".clinerules", "copilot-instructions.md"):
        return True
    if name in ("settings.json", "settings.local.json") and ".claude" in parts:
        return True
    if ".cursor" in parts and "rules" in parts:
        return True
    return ".github" in parts and name.endswith(".instructions.md")


# ----------------------------------------------------------------------------------- compose

_COMPOSE_NAMES = {"docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml"}


def parse_compose(text: str, file: str) -> list[ComposeService]:
    doc = yaml.safe_load(text) or {}
    services = doc.get("services") if isinstance(doc, dict) else None
    out: list[ComposeService] = []
    if not isinstance(services, dict):
        return out
    for name, body in services.items():
        if not isinstance(body, dict):
            continue
        env = body.get("environment")
        env_names: list[str] = []
        if isinstance(env, dict):
            env_names = sorted(str(k) for k in env)
        elif isinstance(env, list):
            env_names = sorted(str(e).split("=", 1)[0] for e in env)
        mounts = [str(v) for v in (body.get("volumes") or []) if isinstance(v, str)]
        out.append(
            ComposeService(
                file=file, name=str(name), image=str(body["image"]) if body.get("image") else None,
                build="build" in body, ports=[str(p) for p in (body.get("ports") or [])][:20],
                privileged=bool(body.get("privileged")), network_mode=str(body["network_mode"]) if body.get("network_mode") else None,
                user=str(body["user"]) if body.get("user") else None, env_names=env_names,
                mounts_docker_socket=any("docker.sock" in m for m in mounts),
                host_mounts=[m.split(":")[0] for m in mounts if m.startswith(("/", "./", "../", "~"))][:10],
            )
        )  # fmt: skip
    return out


# ---------------------------------------------------------------------------------- workflows

_SECRET_REF = re.compile(r"secrets\.([A-Za-z_][A-Za-z0-9_]*)")
_USES = re.compile(r"^\s*-?\s*uses:\s*['\"]?([^\s'\"#]+)", re.MULTILINE)
_PINNED = re.compile(r"@[0-9a-f]{40}$")


def parse_workflow(text: str, file: str) -> Workflow:
    doc = yaml.safe_load(text) or {}
    on = doc.get(True, doc.get("on")) if isinstance(doc, dict) else None  # YAML reads `on:` as true
    if isinstance(on, str):
        triggers = [on]
    elif isinstance(on, list):
        triggers = [str(t) for t in on]
    elif isinstance(on, dict):
        triggers = [str(t) for t in on]
    else:
        triggers = []
    perms = doc.get("permissions") if isinstance(doc, dict) else None
    permissions = (
        perms if isinstance(perms, str) else ("custom" if isinstance(perms, dict) else "default")
    )
    uses = [u for u in _USES.findall(text) if not u.startswith(("./", "docker://"))]
    return Workflow(
        file=file, name=str(doc.get("name") or PurePosixPath(file).stem) if isinstance(doc, dict) else file,
        triggers=sorted(triggers), permissions=permissions, secrets=sorted(set(_SECRET_REF.findall(text))),
        third_party_actions=sorted(set(uses)),
        unpinned_actions=sorted({u for u in uses if not _PINNED.search(u)}),
    )  # fmt: skip


# ------------------------------------------------------------------------------------- deploy

_DEPLOY_FILES = {
    "vercel.json": "vercel", "netlify.toml": "netlify", "fly.toml": "fly.io", "railway.json": "railway",
    "railway.toml": "railway", "render.yaml": "render", "app.yaml": "gcp-app-engine", "serverless.yml": "serverless",
    "serverless.yaml": "serverless", "wrangler.toml": "cloudflare", "wrangler.json": "cloudflare",
    "procfile": "heroku", "firebase.json": "firebase", "amplify.yml": "aws-amplify", "cdk.json": "aws-cdk",
}  # fmt: skip


# ------------------------------------------------------------------------------------ driver


def ingest(root: Path, files: list[str]) -> ConfigIngest:
    result = ConfigIngest(env_vars=read_env_vars(root, files))
    mcp: list[McpServerDef] = []
    harness: list[HarnessFile] = []
    services: list[ComposeService] = []
    workflows: list[Workflow] = []
    deploys: list[tuple[str, str]] = []
    containers: list[ContainerDef] = []
    k8s_secrets: list[K8sSecret] = []
    iac: list[str] = []
    warnings: list[str] = []
    for rel in files:
        p = PurePosixPath(rel)
        name = p.name.lower()
        try:
            if name in MCP_FILES or (name == "mcp.json" and ".vscode" in p.parts):
                mcp += parse_mcp((root / rel).read_text(encoding="utf-8", errors="replace"), rel)
            if is_harness_path(rel):
                harness.append(parse_harness((root / rel).read_bytes(), rel))
            if name in _COMPOSE_NAMES:
                services += parse_compose((root / rel).read_text(encoding="utf-8", errors="replace"), rel)
            if ".github" in p.parts and "workflows" in p.parts and name.endswith((".yml", ".yaml")):
                workflows.append(parse_workflow((root / rel).read_text(encoding="utf-8", errors="replace"), rel))
            if name in _DEPLOY_FILES:
                deploys.append((rel, _DEPLOY_FILES[name]))
            if is_dockerfile(p.name):
                dockerfile = parse_dockerfile((root / rel).read_text(encoding="utf-8", errors="replace"), rel)
                if dockerfile is not None:
                    containers.append(dockerfile)
            elif name.endswith((".yaml", ".yml")) and name not in _COMPOSE_NAMES and ".github" not in p.parts:
                text = (root / rel).read_text(encoding="utf-8", errors="replace")[:MAX_MANIFEST_CHARS]
                if looks_like_kubernetes(text):
                    found, secrets = parse_kubernetes(text, rel)
                    containers += found
                    k8s_secrets += secrets
            elif name.endswith(IAC_SUFFIXES):
                iac.append(rel)
        except (OSError, ValueError, yaml.YAMLError, AttributeError, TypeError) as exc:
            warnings.append(f"{rel}: could not be read as config ({type(exc).__name__})")
    return result.model_copy(
        update={"mcp_servers": mcp, "harness": harness, "services": services, "workflows": workflows,
                "deploy_targets": deploys, "containers": containers, "k8s_secrets": k8s_secrets, "iac_files": iac, "warnings": warnings}  # fmt: skip
    )
