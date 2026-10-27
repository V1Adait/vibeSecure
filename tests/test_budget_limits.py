"""The hard budget holds under parallel calls; oversized and minified input never reaches a model."""

import threading
import time
from pathlib import Path
from typing import Any

from pydantic import BaseModel

from vibesecure.l1.inventory import looks_generated
from vibesecure.l1.slices import build_slice
from vibesecure.model.adapter import ModelRequest, ModelResponse
from vibesecure.model.budget import Budget, Usage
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
