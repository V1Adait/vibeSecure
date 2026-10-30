"""Model adapter: the only module that may import a provider SDK.

The SDK talks to OpenRouter through its OpenAI-compatible endpoint. The adapter's contract is
small: a request carries a fixed prompt prefix (byte-identical across calls of the same kind), the
untrusted content, and a JSON schema; the response is the raw JSON text plus usage. Validation,
retry-once and the budget live in structured.py, so every adapter behaves the same.
"""

import hashlib
import os
from collections.abc import Iterator
from typing import Any, Protocol

from vibesecure.model.budget import Usage
from vibesecure.schema.evidence import Frozen

OPENROUTER_BASE_URL = "https://openrouter.ai/api/v1"
KEY_ENV_VAR = "OPENROUTER_API_KEY"


class ModelRequest(Frozen):
    kind: str
    prefix: str  # system prompt: identical for every call of this kind
    code_slice: str  # the varying, untrusted part
    model: str = ""
    schema_name: str = "result"
    json_schema: dict[str, Any] = {}
    max_output_tokens: int = 2000
    # Hidden "thinking" is off by default: on extraction tasks where code verifies every claim it
    # measured 3x slower, 2.5x dearer, and it ate the output budget so answers came back truncated.
    reasoning: bool = False


class ModelResponse(Frozen):
    raw_json: str
    input_tokens: int = 0
    output_tokens: int = 0
    cost_usd: float | None = None

    @property
    def usage(self) -> Usage:
        return Usage(input_tokens=self.input_tokens, output_tokens=self.output_tokens, cost_usd=self.cost_usd)


class ModelUnavailable(RuntimeError):
    """No model configured. The free scan never needs one."""


class ModelCallFailed(RuntimeError):
    """The provider could not answer (network, auth, rate limit, bad model id). Details are redacted."""


class ModelAdapter(Protocol):
    def complete(self, request: ModelRequest) -> ModelResponse: ...


class UnavailableAdapter:
    def complete(self, request: ModelRequest) -> ModelResponse:
        raise ModelUnavailable("no model endpoint configured")


def request_key(request: ModelRequest) -> str:
    text = f"{request.kind}\0{request.model}\0{request.prefix}\0{request.code_slice}"
    return hashlib.sha256(text.encode()).hexdigest()


class RecordedAdapter:
    """Replays recorded responses by request key. Tests use this; they never call a real model."""

    def __init__(self, responses: dict[str, ModelResponse]) -> None:
        self._responses = responses
        self.requests: list[ModelRequest] = []

    def complete(self, request: ModelRequest) -> ModelResponse:
        self.requests.append(request)
        try:
            return self._responses[request_key(request)]
        except KeyError:
            raise ModelUnavailable("no recorded response for this request") from None


class OpenRouterAdapter:
    """Calls OpenRouter with strict JSON-schema output. The key is read only from the environment."""

    def __init__(
        self,
        api_key: str | None = None,
        base_url: str = OPENROUTER_BASE_URL,
        timeout: float = 120.0,
        max_retries: int = 2,
        client: Any = None,
    ) -> None:
        key = api_key or os.environ.get(KEY_ENV_VAR)
        if client is None:
            if not key:
                raise ModelUnavailable(f"{KEY_ENV_VAR} is not set")
            from openai import OpenAI  # the only place a provider SDK is imported

            client = OpenAI(api_key=key, base_url=base_url, timeout=timeout, max_retries=max_retries)
        self._client = client

    def _create(self, request: ModelRequest, with_reasoning_flag: bool) -> Any:
        # require_parameters: only route to providers that honour strict schemas.
        extra: dict[str, Any] = {"provider": {"require_parameters": True}, "usage": {"include": True}}
        if with_reasoning_flag:
            extra["reasoning"] = {"enabled": request.reasoning}
        return self._client.chat.completions.create(
            model=request.model,
            messages=[
                {"role": "system", "content": request.prefix},
                {"role": "user", "content": request.code_slice},
            ],
            response_format={
                "type": "json_schema",
                "json_schema": {"name": request.schema_name, "strict": True, "schema": request.json_schema},
            },
            temperature=0,
            seed=0,
            max_tokens=request.max_output_tokens,
            extra_body=extra,
        )

    def stream_text(self, model: str, system: str, user: str, max_output_tokens: int) -> Iterator[str | Usage]:
        """Plain-text answer, streamed: text pieces as they arrive, then one Usage at the end. For the chat only;
        scan steps use `complete` with strict JSON."""
        try:
            stream = self._client.chat.completions.create(
                model=model,
                messages=[{"role": "system", "content": system}, {"role": "user", "content": user}],
                max_tokens=max_output_tokens,
                stream=True,
                stream_options={"include_usage": True},
                extra_body={"usage": {"include": True}},
            )
            usage = Usage()
            for chunk in stream:
                if getattr(chunk, "usage", None) is not None:
                    u = chunk.usage
                    cost = (getattr(u, "model_extra", None) or {}).get("cost")
                    usage = Usage(
                        input_tokens=int(getattr(u, "prompt_tokens", 0) or 0), output_tokens=int(getattr(u, "completion_tokens", 0) or 0),
                        cost_usd=float(cost) if isinstance(cost, int | float) else None,
                    )  # fmt: skip
                for choice in getattr(chunk, "choices", None) or []:
                    piece = getattr(getattr(choice, "delta", None), "content", None)
                    if piece:
                        yield piece
            yield usage
        except Exception as exc:  # noqa: BLE001 - the SDK has many error types; none may leak the key
            status = getattr(exc, "status_code", None)
            raise ModelCallFailed(f"{type(exc).__name__}" + (f" (HTTP {status})" if status else "")) from None

    def complete(self, request: ModelRequest) -> ModelResponse:
        try:
            try:
                result = self._create(request, with_reasoning_flag=True)
            except Exception as exc:  # noqa: BLE001
                if getattr(exc, "status_code", None) != 400:
                    raise
                # A model that has no reasoning switch rejects the flag: ask again without it.
                result = self._create(request, with_reasoning_flag=False)
        except Exception as exc:  # noqa: BLE001 - the SDK has many error types; none may leak the key
            status = getattr(exc, "status_code", None)
            raise ModelCallFailed(f"{type(exc).__name__}" + (f" (HTTP {status})" if status else "")) from None
        choice = result.choices[0] if result.choices else None
        content = (choice.message.content if choice is not None else None) or ""
        usage = getattr(result, "usage", None)
        extra = getattr(usage, "model_extra", None) or {}
        cost = extra.get("cost")
        return ModelResponse(
            raw_json=content,
            input_tokens=int(getattr(usage, "prompt_tokens", 0) or 0),
            output_tokens=int(getattr(usage, "completion_tokens", 0) or 0),
            cost_usd=float(cost) if isinstance(cost, int | float) else None,
        )
