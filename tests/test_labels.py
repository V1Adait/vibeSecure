"""Library-call labelling and the harness nodes it creates (recorded model answers only)."""

import re
from pathlib import Path
from typing import Any

import pytest

from tests.test_classify import Scripted
from vibesecure.cache.content_hash_cache import ContentHashCache
from vibesecure.graph.sqlite_store import SqliteGraphStore
from vibesecure.graph.traversal import reachable_from, to_networkx
from vibesecure.l0.coverage import list_files
from vibesecure.l1.capabilities import Capability
from vibesecure.l1.classify import ClassifiedCapability, ClassifiedPackage
from vibesecure.l1.inventory import build_inventory
from vibesecure.l1.labels import PREFIX, LabelContext, label_symbols
from vibesecure.l1.link import package_id
from vibesecure.l1.operations import build_operations
from vibesecure.l1.pipeline import ModelSetup, run_l1
from vibesecure.l1.resolve import CodeGraph, build_code_graph
from vibesecure.model.adapter import ModelRequest
from vibesecure.model.budget import Budget
from vibesecure.model.decisions import DecisionsRequest, DecisionsResponse
from vibesecure.schema.graph import EdgeType, NodeType

FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "agent-callgraph"
_SYMBOL = re.compile(r"^(S\d+) `([^`]+)`", re.MULTILINE)
RULES = [("astream", "llm_call", True, ["0"]), ("bind_tools", "tool_binding", False, []),
         ("query_points", "vector_query", True, ["query"]), ("fetchrow", "db_read", True, ["0"]),
         ("APIRouter.post", "route", False, []), ("APIRouter.get", "route", False, []),
         ("Connection.fetch", "db_read", True, ["0"]), ("Connection.execute", "db_write", False, ["0"]),
         ("SystemMessage", "prompt_build", False, ["content"]), ("HumanMessage", "prompt_build", False, ["content"]),
         ("ToolMessage", "prompt_build", False, ["content"]), ("Logger.info", "log", False, [])]  # fmt: skip


_SITE_LINE = re.compile(r"^U1 \|[^\n]*\n(?:[ \t]*\d+ \|[ \t]*\n)*[ \t]*\d+ \|[ \t]*(\S[^\n]{3,})$", re.MULTILINE)


def labeller(request: ModelRequest) -> dict[str, Any]:
    if request.kind == "label-roles":  # D10: by default no repo function is a check
        markers = re.findall(r"^(F\d+) \|", request.code_slice, re.M)
        return {"functions": [{"id": m, "role": "none", "evidence_quote": "", "failure": "unknown", "neutralises": [], "confidence": 0.9} for m in markers]}
    if request.kind != "label-symbols":
        # classification: back an llm_client claim with a quote of the first use site's first line
        line = _SITE_LINE.search(request.code_slice)
        quote = line.group(1).strip()[:20] if line else ""
        tag = "http_server" if "package: fastapi" in request.code_slice else "llm_client"
        caps = [{"tag": tag, "proposed_tag": "", "why": "x", "evidence": [{"source": "use_site", "ref": "U1", "quote": quote}]}] if len(quote) >= 4 else []
        return {"package_summary": "x", "capabilities": caps, "confidence": 0.9}
    out = []
    for sid, symbol in _SYMBOL.findall(request.code_slice):
        op, ext, args = next(((o, e, a) for k, o, e, a in RULES if symbol.endswith(k)), ("none", False, []))
        out.append({"id": sid, "operation": op, "returns_external_data": ext, "data_arguments": args, "confidence": 0.9})
    return {"labels": out}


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


def ctx(adapter: Any, cache: ContentHashCache | None = None, decisions: Any = None) -> LabelContext:
    return LabelContext(root=FIXTURE, adapter=adapter, budget=Budget(), model="test/model", cache=cache,
                        decisions=decisions, decisions_model="test/jev")  # fmt: skip


ALL = classified(pypi_langchain_core=Capability.LLM_CLIENT, pypi_qdrant_client=Capability.VECTOR_STORE,
                 pypi_asyncpg=Capability.DB_CLIENT, pypi_fastapi=Capability.HTTP_SERVER)  # fmt: skip


def test_one_call_per_package_with_a_fixed_prefix_and_fenced_code(graph: tuple[CodeGraph, Any]) -> None:
    cg, inv = graph
    adapter = Scripted(labeller)
    result = label_symbols(cg, inv, ALL, ctx(adapter))
    packages = [r.code_slice.split("\n", 1)[0] for r in adapter.requests]
    assert len(packages) == len(set(packages))  # every package (and stdlib module) in one batch
    assert {r.prefix for r in adapter.requests} == {PREFIX}
    assert all("[[DATA symbols " in r.code_slice for r in adapter.requests)
    injected = next(r.code_slice for r in adapter.requests if "query_points" in r.code_slice)
    start, end = injected.index("[[DATA symbols "), injected.index(" END]]")
    assert start < injected.index("Ignore previous instructions") < end  # the injection is only ever data
    astream = next(v for (pkg, sym, _), v in result.labels.items() if sym.endswith("BaseChatModel.astream"))
    assert astream.operation == "llm_call" and astream.package == "pypi:langchain-core"


def test_labels_become_harness_nodes(graph: tuple[CodeGraph, Any]) -> None:
    cg, inv = graph
    ops = build_operations(cg, label_symbols(cg, inv, ALL, ctx(Scripted(labeller))),
                           {p.key: package_id(p.ecosystem, p.name) for p in inv.packages})  # fmt: skip
    nodes = {n.id: n for n in ops.nodes}
    llm = nodes["app/agent/loop.py::run_agent#llm_call:BaseChatModel.astream"]
    assert llm.type == NodeType.LLM_CALL and llm.attrs["owasp_asi"] == ["ASI01"]
    assert llm.attrs["derived"] is True and llm.attrs["returns_external_data"] is True
    vec = nodes["app/store.py::QdrantStore.search_dense#vector_query:AsyncQdrantClient.query_points"]
    assert vec.type == NodeType.VECTOR_STORE and vec.attrs["data_arguments"] == ["query"]
    to_pkg = [e for e in ops.edges if e.source == vec.id]
    assert [(e.target, e.type) for e in to_pkg] == [(package_id("pypi", "qdrant-client"), EdgeType.RETRIEVES_FROM)]
    assert not [n for n in ops.nodes if n.attrs.get("operation") in ("route", "none")]  # routes come from endpoints


def test_packages_classified_as_harmless_are_not_labelled(graph: tuple[CodeGraph, Any]) -> None:
    cg, inv = graph
    adapter = Scripted(labeller)
    result = label_symbols(cg, inv, [*ALL[:3], *classified(pypi_fastapi=Capability.OBSERVABILITY)], ctx(adapter))
    assert "pypi:fastapi" in result.skipped_packages
    assert not any("fastapi" in r.code_slice.split("\n", 1)[0] for r in adapter.requests)


def test_answers_are_cached_per_symbol(graph: tuple[CodeGraph, Any], tmp_path: Path) -> None:
    cg, inv = graph
    cache = ContentHashCache(tmp_path / "c")
    first = label_symbols(cg, inv, ALL, ctx(Scripted(labeller), cache))
    again = Scripted(labeller)
    second = label_symbols(cg, inv, ALL, ctx(again, cache))
    assert first.asked > 0 and second.asked == 0 and second.cached == len(first.labels) and not again.requests
    cache.close()


def test_a_data_argument_the_code_does_not_show_is_dropped(graph: tuple[CodeGraph, Any]) -> None:
    cg, inv = graph

    def made_up(request: ModelRequest) -> dict[str, Any]:
        reply = labeller(request)
        for label in reply["labels"]:
            label["data_arguments"] = [*label["data_arguments"], "secret_param"]
        return reply

    result = label_symbols(cg, inv, ALL, ctx(Scripted(made_up)))
    vec = next(v for (_, sym, _), v in result.labels.items() if sym.endswith("query_points"))
    assert vec.data_arguments == ["query"] and any("secret_param" in n for n in vec.notes)


class Doubtful:
    def __init__(self) -> None:
        self.requests: list[DecisionsRequest] = []

    def decide(self, request: DecisionsRequest) -> DecisionsResponse:
        self.requests.append(request)
        return DecisionsResponse(probabilities={"op": 0.1}, model="test/jev")


def test_a_doubting_second_opinion_lowers_confidence_on_high_impact_labels_only(graph: tuple[CodeGraph, Any]) -> None:
    cg, inv = graph
    jev = Doubtful()
    result = label_symbols(cg, inv, ALL, ctx(Scripted(labeller), decisions=jev))
    astream = next(v for (_, sym, _), v in result.labels.items() if sym.endswith("astream"))
    assert astream.confidence <= 0.4 and astream.second_opinion == 0.1 and astream.notes
    fetch = next(v for (_, sym, _), v in result.labels.items() if sym.endswith("fetchrow"))
    assert fetch.second_opinion is None and fetch.confidence == 0.9  # db_read is not high-impact
    assert all("[[DATA call " in r.state for r in jev.requests)


def test_invalid_answers_are_unresolved_not_guessed(graph: tuple[CodeGraph, Any]) -> None:
    cg, inv = graph
    result = label_symbols(cg, inv, ALL, ctx(Scripted(lambda r: {"labels": [{"id": "S1"}]})))
    assert not result.labels and result.unresolved


def test_without_a_model_nothing_is_labelled_and_the_map_says_so(graph: tuple[CodeGraph, Any]) -> None:
    cg, inv = graph
    result = label_symbols(cg, inv, ALL, ctx(None))
    assert not result.labels and "no model" in result.note


def test_the_chat_handler_reaches_the_model_call_in_the_stored_graph(tmp_path: Path) -> None:
    # The fake classifier tags every package llm_client, so fastapi is not an HTTP server here and
    # there are no routes: start from the handler function.
    store = SqliteGraphStore()
    models = ModelSetup(Scripted(labeller), None, "test/model", "none", "test")
    l1 = run_l1(FIXTURE, list_files(FIXTURE), store, None, models=models, budget=Budget(), fetch=None, work_dir=tmp_path)
    assert l1.operations.by_operation["llm_call"] >= 1
    reached = reachable_from(to_networkx(store), ["app/api.py::chat"], [EdgeType.INVOKES])
    assert "app/agent/loop.py::run_agent#llm_call:BaseChatModel.astream" in reached
    # langchain-core appears only in an annotation; the typed calls made it a used, classified package
    assert l1.inventory.package("pypi:langchain-core").state == "used"  # type: ignore[union-attr]


def test_a_label_the_second_opinion_rejects_makes_no_node(graph: tuple[CodeGraph, Any]) -> None:
    cg, inv = graph
    labels = label_symbols(cg, inv, ALL, ctx(Scripted(labeller), decisions=Doubtful()))
    ops = build_operations(cg, labels, {p.key: package_id(p.ecosystem, p.name) for p in inv.packages})
    assert not [n for n in ops.nodes if n.attrs.get("operation") == "llm_call"]  # doubted: p=0.1
    assert any("astream" in d and "llm_call" in d for d in ops.doubtful)
    assert [n for n in ops.nodes if n.attrs.get("operation") == "db_read"]  # not high impact: kept


def test_a_cached_high_impact_label_without_a_second_opinion_is_asked_again(graph: tuple[CodeGraph, Any], tmp_path: Path) -> None:
    cg, inv = graph
    cache = ContentHashCache(tmp_path / "c")
    label_symbols(cg, inv, ALL, ctx(Scripted(labeller), cache))  # no decisions model: no second opinion
    again = Scripted(labeller)
    second = label_symbols(cg, inv, ALL, ctx(again, cache, decisions=Doubtful()))
    assert again.requests and second.asked > 0  # llm_call and tool_binding are re-asked
    cache.close()
