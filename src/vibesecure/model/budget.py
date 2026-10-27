"""Token and cost budget for one scan: a soft cap that needs the user's approval to pass, and a
hard cap that nothing passes.

Reaching the soft cap ($0.50) pauses model steps and asks once whether to continue. Without a yes
(declined, or no one to ask) model steps stop there. With a yes they continue up to the hard cap
($2.00), which can be lowered but never raised. Whatever was skipped is reported, never dropped.
"""

import threading
from collections.abc import Callable

from vibesecure.schema.evidence import Frozen

# Token ceilings sit above what the cost caps allow, so cost is what stops a scan.
DEFAULT_MAX_INPUT_TOKENS = 20_000_000
DEFAULT_MAX_OUTPUT_TOKENS = 3_000_000
DEFAULT_SOFT_CAP_USD = 0.50
HARD_CAP_USD = 2.00  # never exceeded, with or without approval
DEFAULT_MAX_COST_USD = DEFAULT_SOFT_CAP_USD  # kept for callers that pass one cap only

# Asked once when a call would go past the soft cap: (spent so far, soft cap, hard cap) -> go on?
Approval = Callable[[float, float, float], bool]


class Usage(Frozen):
    input_tokens: int = 0
    output_tokens: int = 0
    cost_usd: float | None = None  # as reported by the provider, when it reports one


def estimate_tokens(text: str) -> int:
    """Deliberately high (about 3 characters per token) so the cap errs toward stopping early."""
    return len(text) // 3 + 1


# Until a call has reported its price, cost is estimated from deliberately high per-token prices,
# so the cap errs toward stopping early.
DEFAULT_USD_PER_INPUT_TOKEN = 2.0 / 1_000_000
DEFAULT_USD_PER_OUTPUT_TOKEN = 8.0 / 1_000_000


class Reservation(Frozen):
    input_tokens: int
    output_tokens: int
    cost_usd: float


class Budget:
    """Reserve before a call, settle after it. Calls run in parallel: a check without a
    reservation lets every waiting call see the same remaining budget, and the cap is overshot."""

    def __init__(
        self,
        max_input_tokens: int = DEFAULT_MAX_INPUT_TOKENS,
        max_output_tokens: int = DEFAULT_MAX_OUTPUT_TOKENS,
        max_cost_usd: float = DEFAULT_SOFT_CAP_USD,
        hard_cap_usd: float = HARD_CAP_USD,
        approval: Approval | None = None,
    ) -> None:
        self.max_input_tokens = max_input_tokens
        self.max_output_tokens = max_output_tokens
        self.hard_cap_usd = min(hard_cap_usd, HARD_CAP_USD)
        self.soft_cap_usd = min(max_cost_usd, self.hard_cap_usd)
        self.approval = approval
        self.over_soft: bool | None = None  # None: not asked yet; then the answer
        self.max_cost_usd = self.soft_cap_usd  # the cap in force; raised to the hard cap on approval
        self.input_tokens = 0
        self.output_tokens = 0
        self.cost_usd = 0.0
        self.calls = 0
        self.by_kind: dict[str, tuple[int, float]] = {}  # kind of call -> (calls, cost in USD)
        self.skipped: list[str] = []
        self._held = Reservation(input_tokens=0, output_tokens=0, cost_usd=0.0)
        self._priced_units = 0.0  # input + 4 x output tokens of calls that reported a cost
        self._priced_cost = 0.0
        self._lock = threading.Lock()

    def _estimate(self, input_tokens: int, output_tokens: int) -> float:
        if self._priced_units > 0:
            rate = self._priced_cost / self._priced_units
            return 1.5 * rate * (input_tokens + 4 * output_tokens)
        return input_tokens * DEFAULT_USD_PER_INPUT_TOKEN + output_tokens * DEFAULT_USD_PER_OUTPUT_TOKEN

    def reserve(self, estimated_input: int, estimated_output: int) -> Reservation | None:
        """Hold room for one call, or None when it would not fit under every cap."""
        with self._lock:
            cost = self._estimate(estimated_input, estimated_output)
            h = self._held
            if (
                self.input_tokens + h.input_tokens + estimated_input > self.max_input_tokens
                or self.output_tokens + h.output_tokens + estimated_output > self.max_output_tokens
            ):
                return None
            projected = self.cost_usd + h.cost_usd + cost
            if projected > self.hard_cap_usd:
                return None
            if projected > self.max_cost_usd:
                if self.over_soft is None:
                    # Asked once, under the lock: other calls wait for the answer instead of
                    # each asking, or running past the soft cap while the question is open.
                    self.over_soft = bool(self.approval and self.approval(self.cost_usd, self.soft_cap_usd, self.hard_cap_usd))
                    if self.over_soft:
                        self.max_cost_usd = self.hard_cap_usd
                if projected > self.max_cost_usd:
                    return None
            r = Reservation(input_tokens=estimated_input, output_tokens=estimated_output, cost_usd=cost)
            self._held = Reservation(input_tokens=h.input_tokens + estimated_input, output_tokens=h.output_tokens + estimated_output,
                                     cost_usd=h.cost_usd + cost)  # fmt: skip
            return r

    def settle(self, reservation: Reservation, usage: Usage | None, kind: str = "") -> None:
        """Release the hold and, when the call happened, record what it really used."""
        with self._lock:
            h = self._held
            self._held = Reservation(input_tokens=h.input_tokens - reservation.input_tokens,
                                     output_tokens=h.output_tokens - reservation.output_tokens,
                                     cost_usd=h.cost_usd - reservation.cost_usd)  # fmt: skip
            if usage is not None:
                self._record(usage, kind)

    def allows(self, estimated_input: int, estimated_output: int) -> bool:
        """Would a call of this size fit now (not counting it as held)."""
        r = self.reserve(estimated_input, estimated_output)
        if r is None:
            return False
        self.settle(r, None)
        return True

    def record(self, usage: Usage) -> None:
        with self._lock:
            self._record(usage)

    def _record(self, usage: Usage, kind: str = "") -> None:
        self.calls += 1
        if kind:
            calls, cost = self.by_kind.get(kind, (0, 0.0))
            self.by_kind[kind] = (calls + 1, cost + (usage.cost_usd or 0.0))
        self.input_tokens += usage.input_tokens
        self.output_tokens += usage.output_tokens
        self.cost_usd += usage.cost_usd or 0.0
        if usage.cost_usd:
            self._priced_units += usage.input_tokens + 4 * usage.output_tokens
            self._priced_cost += usage.cost_usd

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
            f"${self.cost_usd:.4f} (soft cap ${self.soft_cap_usd:.2f}, hard cap ${self.hard_cap_usd:.2f})"
        )
        if self.over_soft is True:
            text += "; you approved going past the soft cap"
        elif self.over_soft is False:
            text += "; stopped at the soft cap (not approved to go past it)"
        if self.skipped:
            text += f"; {len(self.skipped)} item(s) skipped because the budget ran out"
        return text
