"""Model adapter: the only place a provider SDK may be imported.

Stub until milestone step 4. The interface fixes the prompt shape: a byte-identical `prefix`
per call kind, with only `code_slice` varying at the end.
"""

import hashlib
from typing import Protocol

from vibesecure.schema.evidence import Frozen


class ModelRequest(Frozen):
    kind: str
    prefix: str
    code_slice: str


class ModelResponse(Frozen):
    raw_json: str
    input_tokens: int = 0
    output_tokens: int = 0


class ModelUnavailable(RuntimeError):
    """No model configured. The free scan never needs one."""


class ModelAdapter(Protocol):
    def complete(self, request: ModelRequest) -> ModelResponse: ...


class UnavailableAdapter:
    def complete(self, request: ModelRequest) -> ModelResponse:
        raise ModelUnavailable("no model endpoint configured")


def request_key(request: ModelRequest) -> str:
    text = f"{request.kind}\0{request.prefix}\0{request.code_slice}"
    return hashlib.sha256(text.encode()).hexdigest()


class RecordedAdapter:
    """Replays recorded responses by request key. Tests use this; they never call a real model."""

    def __init__(self, responses: dict[str, ModelResponse]) -> None:
        self._responses = responses

    def complete(self, request: ModelRequest) -> ModelResponse:
        try:
            return self._responses[request_key(request)]
        except KeyError:
            raise ModelUnavailable("no recorded response for this request") from None
