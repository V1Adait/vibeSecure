"""Second-opinion classifier: OpenRouter's decisions endpoint (a classification model, not a chat model).

A decisions model takes some content (`state`) and typed questions, and returns a probability per
question. We ask one yes/no question per capability and read the probabilities. It cannot quote
evidence, so it never decides anything alone: it is an independent signal compared against the
evidence-checked extraction, and disagreement is reported.

Alpha API (POST /api/alpha/decisions): the request and response shapes follow OpenRouter's
published spec and may change.
"""

import hashlib
import json
import os
from time import perf_counter
from typing import Any, Literal, Protocol

from vibesecure.cache.content_hash_cache import ContentHashCache
from vibesecure.model.adapter import KEY_ENV_VAR, ModelCallFailed, ModelUnavailable
from vibesecure.model.budget import Budget, Usage, estimate_tokens
from vibesecure.schema.evidence import Frozen

DECISIONS_URL = "https://openrouter.ai/api/alpha/decisions"
DEFAULT_DECISIONS_MODEL = "typesafe/jev-1.13"


class YesNoQuestion(Frozen):
    type: Literal["noul"] = "noul"
    instructions: str
    criteria: dict[str, str]


class DecisionsRequest(Frozen):
    model: str
    state: str  # the untrusted content, already sanitised and fenced
    questions: dict[str, YesNoQuestion]


class DecisionsResponse(Frozen):
    probabilities: dict[str, float]  # question name -> probability that the answer is yes
    model: str = ""  # the concrete version that answered
    input_tokens: int = 0
    output_tokens: int = 0
    cost_usd: float | None = None

    @property
    def usage(self) -> Usage:
        return Usage(input_tokens=self.input_tokens, output_tokens=self.output_tokens, cost_usd=self.cost_usd)


class DecisionsAdapter(Protocol):
    def decide(self, request: DecisionsRequest) -> DecisionsResponse: ...


class OpenRouterDecisions:
    def __init__(self, api_key: str | None = None, timeout: float = 60.0, max_retries: int = 2, client: Any = None) -> None:
        key = api_key or os.environ.get(KEY_ENV_VAR)
        if client is None:
            if not key:
                raise ModelUnavailable(f"{KEY_ENV_VAR} is not set")
            from openai import OpenAI  # transport only; imported here with the rest of the model layer

            client = OpenAI(api_key=key, base_url="https://openrouter.ai/api/v1", timeout=timeout, max_retries=max_retries)
        self._client = client

    def decide(self, request: DecisionsRequest) -> DecisionsResponse:
        body = request.model_dump(mode="json")
        try:
            data = self._client.post(DECISIONS_URL, body=body, cast_to=object)
        except Exception as exc:  # noqa: BLE001 - never let a provider error carry the key
            status = getattr(exc, "status_code", None)
            raise ModelCallFailed(f"{type(exc).__name__}" + (f" (HTTP {status})" if status else "")) from None
        try:
            answers = data["answers"]
            probs = {name: float(a["noul"]) for name, a in answers.items() if a.get("type") == "noul"}
            usage = data.get("usage", {})
            cost = usage.get("cost")
            return DecisionsResponse(
                probabilities=probs, model=str(data.get("model", "")),
                input_tokens=int(usage.get("input_tokens", 0)), output_tokens=int(usage.get("output_tokens", 0)),
                cost_usd=float(cost) if isinstance(cost, int | float) else None,
            )  # fmt: skip
        except (KeyError, TypeError, ValueError):
            raise ModelCallFailed("unexpected decisions response") from None


def decision_key(request: DecisionsRequest) -> str:
    return hashlib.sha256(json.dumps(request.model_dump(mode="json"), sort_keys=True).encode()).hexdigest()


def run_decisions(
    adapter: DecisionsAdapter,
    budget: Budget,
    request: DecisionsRequest,
    cache: ContentHashCache | None = None,
    describe: str = "",
) -> dict[str, float] | None:
    """Probabilities per question, or None when the budget is spent or the call fails."""
    key = decision_key(request)
    if cache is not None and (hit := cache.get(key, "decisions-response", "1")) is not None:
        try:
            return dict(DecisionsResponse.model_validate_json(hit).probabilities)
        except ValueError:
            pass
    needed = estimate_tokens(request.state) + sum(estimate_tokens(q.instructions) for q in request.questions.values())
    hold = budget.reserve(needed, 1)
    if hold is None:
        budget.skip(describe or "decisions call")
        return None
    started = perf_counter()
    try:
        response = adapter.decide(request)
    except (ModelUnavailable, ModelCallFailed):
        budget.settle(hold, None)
        return None
    budget.settle(hold, response.usage, "decisions", perf_counter() - started)
    if cache is not None:
        cache.put(key, "decisions-response", "1", response.model_dump_json())
    return dict(response.probabilities)
