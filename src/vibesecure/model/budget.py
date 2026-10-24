"""Hard token and cost budget for one scan.

Exceeding it stops model steps; whatever was skipped is reported, never silently dropped.
"""

import threading

from vibesecure.schema.evidence import Frozen

DEFAULT_MAX_INPUT_TOKENS = 2_000_000
DEFAULT_MAX_OUTPUT_TOKENS = 300_000
DEFAULT_MAX_COST_USD = 0.50


class Usage(Frozen):
    input_tokens: int = 0
    output_tokens: int = 0
    cost_usd: float | None = None  # as reported by the provider, when it reports one


def estimate_tokens(text: str) -> int:
    """Deliberately high (about 3 characters per token) so the cap errs toward stopping early."""
    return len(text) // 3 + 1


class Budget:
    def __init__(
        self,
        max_input_tokens: int = DEFAULT_MAX_INPUT_TOKENS,
        max_output_tokens: int = DEFAULT_MAX_OUTPUT_TOKENS,
        max_cost_usd: float = DEFAULT_MAX_COST_USD,
    ) -> None:
        self.max_input_tokens = max_input_tokens
        self.max_output_tokens = max_output_tokens
        self.max_cost_usd = max_cost_usd
        self.input_tokens = 0
        self.output_tokens = 0
        self.cost_usd = 0.0
        self.calls = 0
        self.skipped: list[str] = []
        self._lock = threading.Lock()

    def allows(self, estimated_input: int, estimated_output: int) -> bool:
        with self._lock:
            return (
                self.input_tokens + estimated_input <= self.max_input_tokens
                and self.output_tokens + estimated_output <= self.max_output_tokens
                and self.cost_usd < self.max_cost_usd
            )

    def record(self, usage: Usage) -> None:
        with self._lock:
            self.calls += 1
            self.input_tokens += usage.input_tokens
            self.output_tokens += usage.output_tokens
            self.cost_usd += usage.cost_usd or 0.0

    def skip(self, what: str) -> None:
        with self._lock:
            self.skipped.append(what)

    @property
    def exhausted(self) -> bool:
        return (
            self.input_tokens >= self.max_input_tokens
            or self.output_tokens >= self.max_output_tokens
            or self.cost_usd >= self.max_cost_usd
        )

    def summary(self) -> str:
        text = (
            f"{self.calls} model call(s), {self.input_tokens:,} input / {self.output_tokens:,} output tokens, "
            f"${self.cost_usd:.4f} of ${self.max_cost_usd:.2f}"
        )
        if self.skipped:
            text += f"; {len(self.skipped)} item(s) skipped because the budget ran out"
        return text
