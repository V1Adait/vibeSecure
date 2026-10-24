import pytest


@pytest.fixture(autouse=True)
def no_real_model_calls(monkeypatch: pytest.MonkeyPatch) -> None:
    """Unit tests never reach a real model: the key is removed from the environment."""
    monkeypatch.delenv("OPENROUTER_API_KEY", raising=False)
