"""Checks for spend and time bounds: an output limit and a timeout at the model call, a rate limit on the route."""

from pathlib import Path
from typing import Any

from tests.test_l2_checks import G, route, spec
from vibesecure.l2.facts import run_facts
from vibesecure.schema.graph import NodeType


def call(g: G, names: list[str], node_id: str = "f.py::ask#llm_call") -> str:
    g.node(node_id, NodeType.LLM_CALL, "client.chat", file="f.py", operation="llm_call", harness={"settings": {"literals": {}, "argument_names": names}})
    return node_id


def facts(g: G, check_id: str, tmp: Path) -> list[Any]:
    return run_facts(g.store, tmp, spec(check_id)).candidates


def test_a_model_call_with_no_output_limit_is_reported_low_and_unsure(tmp_path: Path) -> None:
    g = G()
    call(g, ["model", "messages"])
    (c,) = facts(g, "model-call-without-output-limit", tmp_path)
    assert c.severity.value == "low" and c.confidence == 0.3 and "max_tokens" in c.detail
    assert spec("model-call-without-output-limit").category == "reliability"


def test_a_limit_under_any_of_its_usual_names_clears_it(tmp_path: Path) -> None:
    for name in ("max_tokens", "max_completion_tokens", "maxOutputTokens", "num_predict"):
        g = G()
        call(g, ["model", "messages", name])
        assert facts(g, "model-call-without-output-limit", tmp_path) == []


def test_a_timeout_clears_the_timeout_check_and_its_absence_does_not(tmp_path: Path) -> None:
    g = G()
    call(g, ["model", "messages"])
    assert len(facts(g, "model-call-without-timeout", tmp_path)) == 1
    g = G()
    call(g, ["model", "timeout"])
    assert facts(g, "model-call-without-timeout", tmp_path) == []


def test_the_ids_do_not_depend_on_where_in_the_file_the_call_is(tmp_path: Path) -> None:
    a, b = G(), G()
    call(a, ["model"])
    b.node("f.py::ask#llm_call", NodeType.LLM_CALL, "client.chat", file="f.py", line=90, operation="llm_call", harness={"settings": {"literals": {}, "argument_names": ["model"]}})
    ca, cb = facts(a, "model-call-without-timeout", tmp_path)[0], facts(b, "model-call-without-timeout", tmp_path)[0]
    assert ca.subject == cb.subject


def test_a_route_to_a_model_with_no_rate_limit_is_reported_and_one_with_a_limiter_is_not() -> None:
    g = G()
    route(g, "chat", "/api/chat", "POST", ops=("llm_call",))
    (c,) = g.run("route-model-call-without-rate-limit")
    assert c.severity.value == "medium" and "no rate limit" in c.detail and c.judge is False
    limited = G()
    route(limited, "chat", "/api/chat", "POST", ops=("llm_call", "rate_limit"))
    assert limited.run("route-model-call-without-rate-limit") == []


def test_a_route_that_reaches_no_model_is_not_a_rate_limit_finding() -> None:
    g = G()
    route(g, "save", "/api/notes", "POST", ops=("db_write",))
    assert g.run("route-model-call-without-rate-limit") == []


def test_a_shared_wrapper_that_takes_its_prompt_positionally_is_not_reported(tmp_path: Path) -> None:
    g = G()
    call(g, [])  # model.generate(prompt): the options are set where the model object is made, not here
    assert facts(g, "model-call-without-output-limit", tmp_path) == [] and facts(g, "model-call-without-timeout", tmp_path) == []


def test_a_used_package_that_sends_telemetry_out_is_reported_and_an_unused_or_local_one_is_not(tmp_path: Path) -> None:
    def pkg(g: G, name: str, tag: str, state: str = "used") -> None:
        g.node(f"pkg:pypi/{name}", NodeType.PACKAGE, name, state=state, test_only=False, capabilities=[{"tag": tag, "code_backed": True}])

    g = G()
    pkg(g, "posthog", "telemetry_export")
    pkg(g, "loguru", "observability")
    pkg(g, "sentry-sdk", "telemetry_export", state="declared_only")
    found = [c.subject for c in run_facts(g.store, tmp_path, spec("telemetry-sends-data-out")).candidates]
    assert found == ["pkg:pypi/posthog"]
