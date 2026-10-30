"""The hard budget holds under parallel calls; oversized and minified input never reaches a model."""

import threading
import time
from pathlib import Path
from typing import Any

import pytest

from pydantic import BaseModel

from vibesecure.l1.inventory import looks_generated
from vibesecure.l1.slices import build_slice
from vibesecure.model.adapter import ModelRequest, ModelResponse
from vibesecure.model.budget import Approval, Budget, Usage
from vibesecure.model.structured import MAX_REQUEST_TOKENS, run_structured


class Out(BaseModel):
    ok: bool


class Slow:
    """Every call takes a while and costs $0.10, so parallel calls overlap."""

    def __init__(self) -> None:
        self.calls = 0
        self.lock = threading.Lock()

    def complete(self, request: ModelRequest) -> ModelResponse:
        with self.lock:
            self.calls += 1
        time.sleep(0.05)
        return ModelResponse(raw_json='{"ok": true}', input_tokens=1000, output_tokens=100, cost_usd=0.10)


def test_parallel_calls_cannot_overshoot_the_cost_cap() -> None:
    budget = Budget(max_cost_usd=0.50)
    budget.record(Usage(input_tokens=1000, output_tokens=100, cost_usd=0.10))  # the price is now known
    adapter = Slow()

    def one(_: int) -> Any:
        return run_structured(adapter, budget, kind="t", model="m", prefix="p", content="x" * 3000, output=Out)

    threads = [threading.Thread(target=one, args=(i,)) for i in range(16)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert budget.cost_usd <= 0.50 + 1e-9  # before the fix, every waiting call passed the check at once
    assert adapter.calls < 16 and budget.skipped


def test_a_request_too_large_to_be_real_is_never_sent() -> None:
    adapter = Slow()
    result = run_structured(adapter, Budget(), kind="t", model="m", prefix="p", content="x" * (3 * MAX_REQUEST_TOKENS + 10), output=Out)
    assert result.value is None and (result.unresolved or "").startswith("too_large") and adapter.calls == 0


def test_minified_and_bundled_code_is_recognised() -> None:
    assert looks_generated(b"var a=1;" * 2000)  # one 16 KB line
    assert looks_generated(b"\n".join([b"x" * 400] * 20))  # long lines throughout
    assert not looks_generated(b"\n".join([b"const a = 1;  // ordinary code"] * 400))


def test_slices_cut_long_lines(tmp_path: Path) -> None:
    (tmp_path / "a.js").write_text("short\n" + "y" * 5000 + "\nend\n", encoding="utf-8")
    sl = build_slice(tmp_path, "a.js", 2, 2)
    assert sl is not None and max(len(line) for line in sl.text.splitlines()) < 500 and "[line cut]" in sl.text


def recorder(asked: list[float], answer: bool) -> Approval:
    def ask(spent: float, soft: float, hard: float) -> bool:
        asked.append(spent)
        return answer

    return ask


def spend(budget: Budget, n: int) -> int:
    """n sequential $0.10 calls; returns how many ran."""
    adapter = Slow()
    for _ in range(n):
        run_structured(adapter, budget, kind="t", model="m", prefix="p", content="x" * 3000, output=Out)
    return adapter.calls


def test_without_approval_the_soft_cap_stops_model_steps() -> None:
    asked: list[float] = []
    budget = Budget(max_cost_usd=0.50, approval=recorder(asked, False))  # a front end's own lower cap
    budget.record(Usage(input_tokens=1000, output_tokens=100, cost_usd=0.10))
    spend(budget, 10)
    assert budget.cost_usd <= 0.50 + 1e-9 and len(asked) == 1 and budget.skipped
    assert "not approved" in budget.summary()


def test_with_approval_it_continues_but_never_past_the_hard_cap() -> None:
    asked: list[float] = []
    budget = Budget(max_cost_usd=0.50, approval=recorder(asked, True))
    budget.record(Usage(input_tokens=1000, output_tokens=100, cost_usd=0.10))
    spend(budget, 40)
    assert 0.50 < budget.cost_usd <= 2.00 + 1e-9 and len(asked) == 1  # asked once, not per call
    assert "approved" in budget.summary()


def test_with_no_one_to_ask_a_lower_soft_cap_is_where_it_stops() -> None:
    budget = Budget(max_cost_usd=0.50)
    budget.record(Usage(input_tokens=1000, output_tokens=100, cost_usd=0.10))
    spend(budget, 10)
    assert budget.cost_usd <= 0.50 + 1e-9


def test_the_default_cap_is_two_dollars_with_no_approval_step() -> None:
    asked: list[float] = []
    budget = Budget(approval=recorder(asked, True))
    assert budget.soft_cap_usd == budget.hard_cap_usd == 2.00
    spend(budget, 60)  # far more than $2.00 of calls
    assert budget.cost_usd <= 2.00 + 1e-9 and budget.skipped and asked == []  # stopped at the cap, and nobody was asked
    assert "(cap $2.00)" in budget.summary() and "approve" not in budget.summary()


def test_model_time_is_recorded_per_step() -> None:
    budget = Budget()
    hold = budget.reserve(100, 10)
    assert hold is not None
    budget.settle(hold, Usage(input_tokens=100, output_tokens=10, cost_usd=0.001), "label-symbols", 1.5)
    hold = budget.reserve(100, 10)
    assert hold is not None
    budget.settle(hold, None, "label-symbols", 9.0)  # a call that never happened adds no time
    assert budget.seconds_by_kind == {"label-symbols": 1.5} and budget.by_kind["label-symbols"][0] == 1


def test_the_cap_can_be_set_by_the_user_but_never_past_the_ceiling() -> None:
    # Decided 2026-10-30: Settings may raise the cap, up to $10.00; the default stays $2.00.
    assert Budget(hard_cap_usd=50.0, max_cost_usd=50.0).hard_cap_usd == 10.00
    assert Budget(hard_cap_usd=5.0, max_cost_usd=5.0).soft_cap_usd == 5.00
    assert Budget(max_cost_usd=10.0).soft_cap_usd == 2.00  # without a raised hard cap, the default holds


def test_model_use_is_counted_per_step() -> None:
    budget = Budget()
    adapter = Slow()
    run_structured(adapter, budget, kind="resolve-dispatch", model="m", prefix="p", content="x" * 300, output=Out, max_output_tokens=50)
    run_structured(adapter, budget, kind="resolve-dispatch", model="m", prefix="p", content="y" * 300, output=Out, max_output_tokens=50)
    run_structured(adapter, budget, kind="label-callsites", model="m", prefix="p", content="z" * 300, output=Out, max_output_tokens=50)
    assert budget.by_kind["resolve-dispatch"][0] == 2 and budget.by_kind["label-callsites"][0] == 1
    assert abs(budget.by_kind["resolve-dispatch"][1] - 0.20) < 1e-9 and sum(c for _, c in budget.by_kind.values()) == pytest.approx(budget.cost_usd)
