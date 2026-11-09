"""Library-call labelling from knowledge packs and the coding agent's answers, and the harness nodes it creates."""

from pathlib import Path
from typing import Any

import pytest

from tests.agent import FIXTURE, FIXTURE_LABELS, label_from, scan_with_agent, with_classification
from vibesecure.graph.traversal import reachable_from, to_networkx
from vibesecure.l0.coverage import list_files
from vibesecure.l1.answers import AnswerRejected, AnswerStore
from vibesecure.l1.capabilities import Capability
from vibesecure.l1.classify import ClassifiedCapability, ClassifiedPackage
from vibesecure.l1.inventory import build_inventory
from vibesecure.l1.labels import LabelContext, label_package, label_symbols
from vibesecure.l1.link import package_id
from vibesecure.l1.operations import build_operations
from vibesecure.l1.resolve import CodeGraph, build_code_graph
from vibesecure.schema.graph import EdgeType, NodeType


def cap(tag: Capability) -> ClassifiedCapability:
    return ClassifiedCapability(tag=tag, why="x", evidence=[], code_backed=True, views=["code_only"])


def classified(**tags: Capability) -> list[ClassifiedPackage]:
    return [ClassifiedPackage(key=k.replace("_", "-").replace("pypi-", "pypi:"), state="used", status="classified",  # type: ignore[arg-type]
                              capabilities=[cap(t)]) for k, t in tags.items()]  # fmt: skip


@pytest.fixture(scope="module")
def graph(tmp_path_factory: pytest.TempPathFactory) -> tuple[CodeGraph, Any]:
    files = list_files(FIXTURE)
    inv = build_inventory(FIXTURE, files)
    return build_code_graph(FIXTURE, files, inv, tmp_path_factory.mktemp("w")), inv


ALL = classified(pypi_langchain_core=Capability.LLM_CLIENT, pypi_qdrant_client=Capability.VECTOR_STORE,
                 pypi_asyncpg=Capability.DB_CLIENT, pypi_fastapi=Capability.HTTP_SERVER)  # fmt: skip


def agent_labels(cg: CodeGraph, extra_args: list[str] | None = None) -> AnswerStore:
    """The answers a coding agent gives to every `label_call` item of the fixture."""
    store = AnswerStore()
    for ext in cg.externals:
        pkg = label_package(ext)
        if not pkg:
            continue
        op, ret, args = next(((o, e, a) for k, o, e, a in FIXTURE_LABELS if ext.symbol.endswith(k)), ("none", False, []))
        store.submit(f"label:{pkg}:{ext.symbol}", "label_call",
                     {"operation": op, "returns_external_data": ret, "data_arguments": [*args, *(extra_args or [])], "confidence": 0.9})  # fmt: skip
    return store


def ctx(answers: AnswerStore | None) -> LabelContext:
    return LabelContext(root=FIXTURE, answers=answers)


def test_agent_labels_are_used_and_say_where_they_came_from(graph: tuple[CodeGraph, Any]) -> None:
    cg, inv = graph
    result = label_symbols(cg, inv, ALL, ctx(agent_labels(cg)))
    astream = next(v for (pkg, sym, _), v in result.labels.items() if sym.endswith("BaseChatModel.astream"))
    assert astream.operation == "llm_call" and astream.package == "pypi:langchain-core" and astream.source == "agent"
    assert astream.confidence <= 0.7 and result.from_agent > 0


def test_labels_become_harness_nodes(graph: tuple[CodeGraph, Any]) -> None:
    cg, inv = graph
    ops = build_operations(cg, label_symbols(cg, inv, ALL, ctx(agent_labels(cg))),
                           {p.key: package_id(p.ecosystem, p.name) for p in inv.packages})  # fmt: skip
    nodes = {n.id: n for n in ops.nodes}
    llm = nodes["app/agent/loop.py::run_agent#llm_call:BaseChatModel.astream"]
    assert llm.type == NodeType.LLM_CALL and llm.attrs["owasp_asi"] == ["ASI01"] and llm.attrs["labelled_by"] == "agent"
    assert llm.attrs["derived"] is True and llm.attrs["returns_external_data"] is True
    vec = nodes["app/store.py::QdrantStore.search_dense#vector_query:AsyncQdrantClient.query_points"]
    assert vec.type == NodeType.VECTOR_STORE and vec.attrs["data_arguments"] == ["query"]
    to_pkg = [e for e in ops.edges if e.source == vec.id]
    assert [(e.target, e.type) for e in to_pkg] == [(package_id("pypi", "qdrant-client"), EdgeType.RETRIEVES_FROM)]
    assert not [n for n in ops.nodes if n.attrs.get("operation") in ("route", "none")]  # routes come from endpoints


def test_packages_classified_as_harmless_are_not_asked_about(graph: tuple[CodeGraph, Any]) -> None:
    cg, inv = graph
    result = label_symbols(cg, inv, [*ALL[:3], *classified(pypi_fastapi=Capability.OBSERVABILITY)], ctx(None))
    assert "pypi:fastapi" in result.skipped_packages


def test_a_data_argument_the_code_does_not_show_is_dropped(graph: tuple[CodeGraph, Any]) -> None:
    cg, inv = graph
    result = label_symbols(cg, inv, ALL, ctx(agent_labels(cg, extra_args=["secret_param"])))
    vec = next(v for (_, sym, _), v in result.labels.items() if sym.endswith("query_points"))
    assert vec.data_arguments == ["query"] and any("secret_param" in n for n in vec.notes)


def test_an_answer_that_does_not_fit_the_schema_is_refused_when_submitted() -> None:
    with pytest.raises(AnswerRejected):
        AnswerStore().submit("label:pypi:x:f", "label_call", {"operation": "teleport"})
    with pytest.raises(AnswerRejected):
        AnswerStore().submit("label:pypi:x:f", "label_call", {"id": "S1"})


def test_without_answers_nothing_is_labelled_and_the_map_says_who_is_waited_for(graph: tuple[CodeGraph, Any]) -> None:
    cg, inv = graph
    result = label_symbols(cg, inv, ALL, ctx(None))
    assert result.from_agent == 0 and "coding agent" in result.note
    assert all(label.source == "knowledge" for label in result.labels.values())  # only reviewed packs, if any cover a call


def test_the_chat_handler_reaches_the_model_call_in_the_stored_graph(tmp_path: Path) -> None:
    l1, store, _, _ = scan_with_agent(FIXTURE, tmp_path, with_classification(FIXTURE, label_from(FIXTURE_LABELS)))
    assert l1.operations.by_operation["llm_call"] >= 1
    reached = reachable_from(to_networkx(store), ["app/api.py::chat"], [EdgeType.INVOKES])
    assert "app/agent/loop.py::run_agent#llm_call:BaseChatModel.astream" in reached
    # langchain-core appears only in an annotation; the typed calls made it a used package
    assert l1.inventory.package("pypi:langchain-core").state == "used"  # type: ignore[union-attr]
