"""Containers from Dockerfiles and Kubernetes manifests, and findings in files that have no code node."""

from pathlib import Path
from typing import Any

import pytest

from vibesecure.graph.sqlite_store import SqliteGraphStore
from vibesecure.l0.coverage import build_coverage, list_files
from vibesecure.l0.scan import L0Result
from vibesecure.l1.config import ingest
from vibesecure.l1.infra import looks_like_kubernetes, parse_dockerfile, parse_kubernetes, pin_of
from vibesecure.l1.link import module_id
from vibesecure.l1.pipeline import L1Result, ModelSetup, run_l1
from vibesecure.schema.evidence import Evidence, SyntaxSpan
from vibesecure.schema.finding import Finding, FixType, Layer, Severity, stable_finding_id
from vibesecure.schema.graph import EdgeType, NodeType

FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "infra-manifests"


def read(rel: str) -> str:
    return (FIXTURE / rel).read_text(encoding="utf-8")


# ------------------------------------------------------------------------------------ Dockerfile


def test_the_last_stage_decides_who_the_container_runs_as_and_what_it_bakes_in() -> None:
    c = parse_dockerfile(read("Dockerfile"), "Dockerfile")
    assert c is not None and c.image == "node:20" and c.image_pin == "tag"  # `FROM build` resolves to the stage's own base image
    assert c.runs_as_root is True and c.user is None  # no USER instruction
    assert c.ports == ["3000", "8080"] and c.env_names == ["API_KEY", "BUILD_ID", "PORT"]
    assert c.baked_secrets == ["API_KEY"]  # a secret-looking name with a literal value; the value is never stored
    assert c.flags == ["copies a .env file into the image", "pipes a download into a shell"]  # the continued RUN line is joined
    assert "abc123" not in c.model_dump_json()


def test_a_digest_pinned_non_root_image() -> None:
    c = parse_dockerfile(read("api/Dockerfile"), "api/Dockerfile")
    assert c is not None and c.image_pin == "digest" and c.runs_as_root is False and c.user == "app" and c.name == "api"


@pytest.mark.parametrize("image, pin", [("node", "none"), ("node:latest", "latest"), ("node:20", "tag"), ("ghcr.io/o/n@sha256:abc", "digest"), ("localhost:5000/app", "none")])
def test_how_an_image_is_pinned(image: str, pin: str) -> None:
    assert pin_of(image) == pin


def test_a_file_without_from_is_no_container() -> None:
    assert parse_dockerfile("# only a comment\nRUN echo hi\n", "Dockerfile") is None


# -------------------------------------------------------------------------------------- Kubernetes


def test_workload_security_settings_exposure_and_secret_names() -> None:
    containers, secrets = parse_kubernetes(read("k8s/app.yaml"), "k8s/app.yaml")
    web = next(c for c in containers if c.name == "Deployment/web/web")
    assert web.privileged and web.host_network and web.host_mounts == ["/var/run/docker.sock"] and web.image_pin == "latest"
    assert web.exposure == ["service:LoadBalancer"] and web.secret_refs == ["db-creds"] and web.baked_secrets == ["API_TOKEN"]
    assert "no resource limits" in web.flags and web.namespace == "prod" and web.ports == ["8080"]
    worker = next(c for c in containers if c.name == "Deployment/worker/worker")
    assert worker.runs_as_root is False and worker.read_only_root_filesystem is True and worker.allow_privilege_escalation is False
    assert worker.image_pin == "digest" and worker.exposure == [] and worker.flags == [] and not worker.privileged
    assert [(s.name, s.keys, s.values_committed) for s in secrets] == [("db-creds", ["password"], True)]
    assert "hunter2" not in repr(secrets) and "not-a-real-token" not in repr(containers)  # names only


def test_helm_templates_and_other_yaml_are_not_read_as_manifests() -> None:
    assert not looks_like_kubernetes("apiVersion: v1\nkind: Service\nname: {{ .Values.name }}\n")
    assert not looks_like_kubernetes("services:\n  web:\n    image: x\n")


def test_infrastructure_as_code_is_listed_not_read() -> None:
    cfg = ingest(FIXTURE, list_files(FIXTURE))
    assert cfg.iac_files == ["terraform/main.tf"] and len(cfg.containers) == 4


# ------------------------------------------------------------------------------------- the graph


def finding(file: str, check: str) -> Finding:
    ev = Evidence(file=file, start_line=3, end_line=3, span=SyntaxSpan(node_type="x", start_byte=0, end_byte=1), extraction_method="t")
    return Finding(id=stable_finding_id(check, file, [check]), check_id=check, layer=Layer.L0, severity=Severity.HIGH, confidence=0.8, title=check,
                   message=check, source_tool="trivy", evidence=ev, node_ids=[check], fix_type=FixType.GUIDANCE)  # fmt: skip


@pytest.fixture(scope="module")
def mapped(tmp_path_factory: pytest.TempPathFactory) -> tuple[L1Result, SqliteGraphStore]:
    files = list_files(FIXTURE)
    findings = [finding("Dockerfile", "root-user"), finding("terraform/main.tf", "public-bucket"), finding("k8s/app.yaml", "privileged")]
    l0 = L0Result(findings=findings, runs=[], coverage=build_coverage(files, []))
    store = SqliteGraphStore()
    l1 = run_l1(FIXTURE, files, store, None, l0=l0, models=ModelSetup(None, None, "m", "n", "none"), fetch=None, work_dir=tmp_path_factory.mktemp("w"))
    return l1, store


def test_containers_and_secrets_are_graph_nodes(mapped: tuple[L1Result, SqliteGraphStore]) -> None:
    _, store = mapped
    docker = store.get_node("Dockerfile::container")
    assert docker is not None and docker.type == NodeType.CONTAINER and docker.attrs["runs_as_root"] is True and docker.evidence.start_line == 6
    web = store.get_node("k8s/app.yaml::k8s:Deployment/web/web")
    assert web is not None and web.attrs["privileged"] is True and web.attrs["exposure"] == ["service:LoadBalancer"]
    secret = store.get_node("k8s-secret:prod/db-creds")
    assert secret is not None and secret.attrs["values_committed"] is True and secret.attrs["keys"] == ["password"]
    reads = {(e.source, e.target) for e in store.edges(EdgeType.READS_FROM)}
    assert (web.id, secret.id) in reads and (web.id, "env:DB_PASSWORD") in reads
    assert ("Dockerfile::container", "env:API_KEY") in reads


def test_findings_in_config_and_iac_files_attach_to_a_file_node(mapped: tuple[L1Result, SqliteGraphStore]) -> None:
    l1, store = mapped
    for file, check in (("Dockerfile", "root-user"), ("terraform/main.tf", "public-bucket"), ("k8s/app.yaml", "privileged")):
        node = store.get_node(module_id(file))
        assert node is not None and node.attrs["kind"] == "file"
        assert [store.get_finding(f).check_id for f in store.findings_for_node(node.id)] == [check]  # type: ignore[union-attr]
    defines = {(e.source, e.target) for e in store.edges(EdgeType.INVOKES) if e.attrs.get("role") == "defines"}
    assert (module_id("Dockerfile"), "Dockerfile::container") in defines and (module_id("k8s/app.yaml"), "k8s/app.yaml::k8s:Deployment/web/web") in defines
    assert l1.link.unattached_findings == 3


def test_ids_do_not_depend_on_line_numbers(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "Dockerfile").write_text("# a comment\n\n\nFROM node:20\nUSER app\n", encoding="utf-8")
    store = SqliteGraphStore()
    run_l1(repo, list_files(repo), store, None, models=ModelSetup(None, None, "m", "n", "none"), fetch=None, work_dir=tmp_path / "w")
    node: Any = store.get_node("Dockerfile::container")
    assert node is not None and node.evidence.start_line == 4 and node.attrs["runs_as_root"] is False
