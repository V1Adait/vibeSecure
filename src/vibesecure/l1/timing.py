"""Where a scan spends its time: a clock that is read between phases.

Kept in the result and printed in the report, so a slow scan on a user's repo says which phase is
slow instead of leaving it to guesswork.
"""

from collections.abc import Callable
from dataclasses import dataclass, field
from time import perf_counter


@dataclass
class PhaseClock:
    seconds: dict[str, float] = field(default_factory=dict)
    on_done: Callable[[str, float], None] | None = None  # told each phase and its seconds as it ends (progress output)
    spend: Callable[[], float] | None = None  # total model cost so far (USD); read at each mark to charge the phase
    dollars: dict[str, float] = field(default_factory=dict)
    _last: float = field(default_factory=perf_counter)
    _last_spend: float = 0.0

    def mark(self, phase: str) -> None:
        """Charge the time since the last mark (or the start) to `phase`."""
        now = perf_counter()
        spent = now - self._last
        self.seconds[phase] = self.seconds.get(phase, 0.0) + spent
        self._last = now
        if self.spend is not None:
            total = self.spend()
            self.dollars[phase] = self.dollars.get(phase, 0.0) + (total - self._last_spend)
            self._last_spend = total
        if self.on_done is not None:
            self.on_done(phase, spent)

    def summary(self, top: int = 8) -> str:
        total = sum(self.seconds.values()) or 1.0
        ranked = sorted(self.seconds.items(), key=lambda kv: -kv[1])
        def cost(name: str) -> str:
            return f", ${self.dollars[name]:.4f}" if self.dollars.get(name, 0.0) >= 0.00005 else ""

        return ", ".join(f"{name} {secs:.0f}s ({100 * secs / total:.0f}%{cost(name)})" for name, secs in ranked[:top] if secs >= 0.5) or "under a second"
