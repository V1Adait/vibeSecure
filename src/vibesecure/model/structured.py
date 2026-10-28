"""Run one model call with strict schema output, a budget check, and retry-once-then-unresolved."""

import copy
from time import perf_counter
from dataclasses import dataclass
from typing import Any

from pydantic import BaseModel, ValidationError

from vibesecure.cache.content_hash_cache import ContentHashCache
from vibesecure.model.adapter import (
    ModelAdapter,
    ModelCallFailed,
    ModelRequest,
    ModelUnavailable,
    ModelResponse,
    request_key,
)
from vibesecure.model.budget import Budget, estimate_tokens

# One request this large means something is wrong (a minified file in a slice): never send it.
MAX_REQUEST_TOKENS = 60_000


@dataclass
class Structured[T: BaseModel]:
    value: T | None
    unresolved: str | None = None  # why there is no value: budget, call_failed, invalid_output, unavailable


def strict_schema(model: type[BaseModel]) -> dict[str, Any]:
    """The model's JSON schema in the shape strict structured outputs require.

    Every object must forbid extra keys and list every property as required (optional values are
    expressed as nullable, not as missing).
    """
    schema = copy.deepcopy(model.model_json_schema())

    def fix(node: Any) -> None:
        if isinstance(node, dict):
            if node.get("type") == "object" or "properties" in node:
                node["additionalProperties"] = False
                node["required"] = sorted(node.get("properties", {}))
            node.pop("default", None)
            for value in node.values():
                fix(value)
        elif isinstance(node, list):
            for item in node:
                fix(item)

    fix(schema)
    return schema


def run_structured[T: BaseModel](
    adapter: ModelAdapter,
    budget: Budget,
    *,
    kind: str,
    model: str,
    prefix: str,
    content: str,
    output: type[T],
    max_output_tokens: int = 2000,
    describe: str = "",
    cache: ContentHashCache | None = None,
) -> Structured[T]:
    request = ModelRequest(
        kind=kind, prefix=prefix, code_slice=content, model=model, schema_name=output.__name__,
        json_schema=strict_schema(output), max_output_tokens=max_output_tokens,
    )  # fmt: skip
    needed = estimate_tokens(prefix) + estimate_tokens(content)
    cache_key = request_key(request)
    if cache is not None and (hit := cache.get(cache_key, "model-response", "1")) is not None:
        try:
            return Structured(output.model_validate_json(ModelResponse.model_validate_json(hit).raw_json))
        except ValidationError:
            pass  # a stale or damaged entry: ask again
    if needed > MAX_REQUEST_TOKENS:
        return Structured(None, f"too_large: about {needed:,} tokens")
    last_error = ""
    for attempt in range(2):  # the first try, and one retry on invalid output
        hold = budget.reserve(needed, max_output_tokens)
        if hold is None:
            budget.skip(describe or kind)
            return Structured(None, "budget")
        if attempt == 1:
            request = request.model_copy(
                update={"code_slice": content + f"\n\nYour previous reply was not valid ({last_error}). Reply with valid JSON only."}
            )
        started = perf_counter()
        try:
            response = adapter.complete(request)
        except ModelUnavailable:
            budget.settle(hold, None)
            return Structured(None, "unavailable")
        except ModelCallFailed as exc:
            budget.settle(hold, None)
            return Structured(None, f"call_failed: {exc}")
        budget.settle(hold, response.usage, kind, perf_counter() - started)
        try:
            value = output.model_validate_json(response.raw_json)
            if cache is not None:  # only answers that passed validation are worth reusing
                cache.put(cache_key, "model-response", "1", response.model_dump_json())
            return Structured(value)
        except ValidationError as exc:
            last_error = f"{exc.error_count()} schema error(s)"
    return Structured(None, "invalid_output")
