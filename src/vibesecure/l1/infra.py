"""Containers from Dockerfiles and Kubernetes manifests (3.4); compose and workflows are in config.py.

Manifest detectors, not parsers of a language: a Dockerfile is read instruction by instruction (the
instruction word, line continuations, nothing else), Kubernetes manifests with PyYAML's safe loader.
Only what a security review asks about a container is kept: where the image comes from and how it
is pinned, who it runs as, what it exposes, which secrets it names, and what widens its rights.
Values are never stored, only names. Terraform and other infrastructure-as-code are not read here
(no approved parser); the L0 scanner for them is Trivy.
"""

import re
from pathlib import PurePosixPath
from typing import Any

import yaml

from vibesecure.schema.evidence import Frozen

_SECRET_NAME = re.compile(r"(KEY|TOKEN|SECRET|PASSWORD|PASSWD|CREDENTIAL|PRIVATE|DSN|BEARER)", re.IGNORECASE)
_PIPE_TO_SHELL = re.compile(r"(curl|wget)\b[^|;&]*\|\s*(sudo\s+)?(ba|z|da)?sh\b", re.IGNORECASE)
WORKLOADS = ("Deployment", "StatefulSet", "DaemonSet", "ReplicaSet", "Job", "CronJob", "Pod")
IAC_SUFFIXES = (".tf", ".tfvars", ".bicep", ".hcl")


class ContainerDef(Frozen):
    file: str
    name: str
    kind: str  # "dockerfile" or "kubernetes"
    workload: str | None = None  # Deployment, Pod, ...
    namespace: str | None = None
    line: int = 1
    image: str | None = None
    image_pin: str | None = None  # "digest", "tag", "latest" (a latest tag) or "none" (no tag)
    runs_as_root: bool | None = None  # None when it cannot be told from the file
    user: str | None = None
    ports: list[str] = []
    env_names: list[str] = []
    secret_refs: list[str] = []  # Kubernetes Secrets the container reads
    baked_secrets: list[str] = []  # secret-looking names given a literal value in the file
    privileged: bool = False
    allow_privilege_escalation: bool | None = None
    read_only_root_filesystem: bool | None = None
    host_network: bool = False
    host_mounts: list[str] = []
    exposure: list[str] = []  # how traffic reaches it: "service:LoadBalancer", "service:NodePort", "ingress"
    flags: list[str] = []


class K8sSecret(Frozen):
    file: str
    namespace: str
    name: str
    keys: list[str]  # names only
    values_committed: bool  # the manifest contains the data itself


def pin_of(image: str) -> str:
    if "@sha256:" in image:
        return "digest"
    last = image.rsplit("/", 1)[-1]
    if ":" not in last:
        return "none"
    return "latest" if last.rsplit(":", 1)[1] == "latest" else "tag"


# ------------------------------------------------------------------------------------ Dockerfile


def _instructions(text: str) -> list[tuple[int, str, str]]:
    """(line, INSTRUCTION, arguments) with continuation lines joined and comments dropped."""
    out: list[tuple[int, str, str]] = []
    pending, start = "", 0
    for number, raw in enumerate(text.splitlines(), start=1):
        line = raw.strip()
        if not pending and (not line or line.startswith("#")):
            continue
        if line.startswith("#"):  # a comment inside a continued instruction
            continue
        if not pending:
            start = number
        if line.endswith("\\"):
            pending += line[:-1] + " "
            continue
        full = (pending + line).strip()
        pending = ""
        word, _, rest = full.partition(" ")
        out.append((start, word.upper(), rest.strip()))
    return out


def parse_dockerfile(text: str, file: str) -> ContainerDef | None:
    """The container the Dockerfile's last stage builds, or None if it has no FROM."""
    stages: dict[str, str] = {}  # alias -> image it started from
    final: dict[str, Any] | None = None
    for line, word, rest in _instructions(text):
        if word == "FROM":
            parts = [p for p in rest.split() if not p.startswith("--")]
            if not parts:
                continue
            image = parts[0]
            alias = parts[2] if len(parts) >= 3 and parts[1].lower() == "as" else None
            origin = stages.get(image, image)
            if alias:
                stages[alias] = origin
            final = {"line": line, "image": origin, "user": None, "ports": [], "env": [], "baked": [], "flags": []}
        elif final is None:
            continue
        elif word == "USER":
            final["user"] = rest.split(":")[0].strip() or None
        elif word == "EXPOSE":
            final["ports"] += [p for p in rest.split() if p]
        elif word in ("ENV", "ARG"):
            pairs = re.findall(r"([A-Za-z_][A-Za-z0-9_]*)(?:=(\"[^\"]*\"|'[^']*'|\S*))?", rest) if "=" in rest or word == "ARG" else [tuple(rest.split(None, 1) + [""])[:2]]
            for key, value in pairs:
                final["env"].append(key)
                literal = str(value).strip("\"'")
                if _SECRET_NAME.search(key) and literal and not literal.startswith("$"):
                    final["baked"].append(key)
        elif word in ("COPY", "ADD"):
            sources = [a for a in rest.split() if not a.startswith("--")][:-1]
            if any(PurePosixPath(s).name.startswith(".env") for s in sources):
                final["flags"].append("copies a .env file into the image")
            if word == "ADD" and any(s.startswith(("http://", "https://")) for s in sources):
                final["flags"].append("ADD downloads from a URL")
        elif word == "RUN" and _PIPE_TO_SHELL.search(rest):
            final["flags"].append("pipes a download into a shell")
    if final is None:
        return None
    user = final["user"]
    parent = PurePosixPath(file).parent.name
    return ContainerDef(
        file=file, name=parent or PurePosixPath(file).name, kind="dockerfile", line=final["line"], image=final["image"],
        image_pin=pin_of(final["image"]), user=user, runs_as_root=user is None or user.lower() in ("root", "0"),
        ports=sorted(set(final["ports"]))[:20], env_names=sorted(set(final["env"])), baked_secrets=sorted(set(final["baked"])),
        flags=sorted(set(final["flags"])),
    )  # fmt: skip


def is_dockerfile(name: str) -> bool:
    lowered = name.lower()
    return lowered == "dockerfile" or lowered.startswith("dockerfile.") or lowered.endswith(".dockerfile")


# -------------------------------------------------------------------------------------- Kubernetes


def _pod_spec(kind: str, doc: dict[str, Any]) -> tuple[dict[str, Any], dict[str, str]]:
    spec = doc.get("spec") or {}
    if kind == "Pod":
        return spec, dict((doc.get("metadata") or {}).get("labels") or {})
    if kind == "CronJob":
        template = ((spec.get("jobTemplate") or {}).get("spec") or {}).get("template") or {}
    else:
        template = spec.get("template") or {}
    return template.get("spec") or {}, dict((template.get("metadata") or {}).get("labels") or {})


def parse_kubernetes(text: str, file: str) -> tuple[list[ContainerDef], list[K8sSecret]]:
    docs = [d for d in yaml.safe_load_all(text) if isinstance(d, dict) and "kind" in d and "apiVersion" in d]
    services = [d for d in docs if d["kind"] == "Service"]
    ingress_backends = {
        str(((p.get("backend") or {}).get("service") or {}).get("name"))
        for d in docs if d["kind"] == "Ingress"
        for rule in ((d.get("spec") or {}).get("rules") or []) for p in ((rule.get("http") or {}).get("paths") or [])
    }  # fmt: skip
    containers: list[ContainerDef] = []
    secrets: list[K8sSecret] = []
    for doc in docs:
        kind, meta = str(doc["kind"]), doc.get("metadata") or {}
        namespace = str(meta.get("namespace") or "default")
        if kind == "Secret":
            keys = sorted({*(doc.get("data") or {}), *(doc.get("stringData") or {})})
            secrets.append(K8sSecret(file=file, namespace=namespace, name=str(meta.get("name", "?")), keys=[str(k) for k in keys], values_committed=bool(keys)))
            continue
        if kind not in WORKLOADS:
            continue
        pod, labels = _pod_spec(kind, doc)
        exposure: list[str] = []
        for svc in services:
            selector = (svc.get("spec") or {}).get("selector") or {}
            if selector and all(labels.get(k) == v for k, v in selector.items()):
                stype = str((svc.get("spec") or {}).get("type") or "ClusterIP")
                if stype != "ClusterIP":
                    exposure.append(f"service:{stype}")
                if str((svc.get("metadata") or {}).get("name")) in ingress_backends:
                    exposure.append("ingress")
        host_mounts = [str((v.get("hostPath") or {}).get("path")) for v in pod.get("volumes") or [] if isinstance(v, dict) and v.get("hostPath")]
        for c in pod.get("containers") or []:
            if not isinstance(c, dict):
                continue
            sc = c.get("securityContext") or {}
            psc = pod.get("securityContext") or {}
            run_non_root = sc.get("runAsNonRoot", psc.get("runAsNonRoot"))
            uid = sc.get("runAsUser", psc.get("runAsUser"))
            root = True if uid == 0 else (False if run_non_root is True or (uid is not None and uid != 0) else None)
            env = [e for e in c.get("env") or [] if isinstance(e, dict)]
            refs = [str(((e.get("valueFrom") or {}).get("secretKeyRef") or {}).get("name")) for e in env if (e.get("valueFrom") or {}).get("secretKeyRef")]
            refs += [str((f.get("secretRef") or {}).get("name")) for f in c.get("envFrom") or [] if isinstance(f, dict) and f.get("secretRef")]
            baked = [str(e["name"]) for e in env if "value" in e and e.get("value") and _SECRET_NAME.search(str(e.get("name")))]
            image = str(c["image"]) if c.get("image") else None
            flags = [] if (c.get("resources") or {}).get("limits") else ["no resource limits"]
            containers.append(ContainerDef(
                file=file, name=f"{kind}/{meta.get('name', '?')}/{c.get('name', '?')}", kind="kubernetes", workload=kind, namespace=namespace, image=image,
                image_pin=pin_of(image) if image else None, runs_as_root=root, user=str(uid) if uid is not None else None,
                ports=[str(p.get("containerPort")) for p in c.get("ports") or [] if isinstance(p, dict)][:20],
                env_names=sorted(str(e.get("name")) for e in env), secret_refs=sorted(set(refs)), baked_secrets=sorted(set(baked)),
                privileged=bool(sc.get("privileged")), allow_privilege_escalation=sc.get("allowPrivilegeEscalation"),
                read_only_root_filesystem=sc.get("readOnlyRootFilesystem"), host_network=bool(pod.get("hostNetwork")),
                host_mounts=host_mounts[:10], exposure=sorted(set(exposure)), flags=flags,
            ))  # fmt: skip
    return containers, secrets


def looks_like_kubernetes(text: str) -> bool:
    return "apiVersion:" in text and "kind:" in text and "{{" not in text  # Helm templates are not YAML until rendered
