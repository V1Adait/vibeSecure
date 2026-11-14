import pytest


@pytest.fixture(autouse=True)
def no_real_model_calls(monkeypatch: pytest.MonkeyPatch) -> None:
    """Unit tests never reach a real model: the key is removed from the environment."""
    monkeypatch.delenv("OPENROUTER_API_KEY", raising=False)


@pytest.fixture(autouse=True)
def no_real_run_list(monkeypatch: pytest.MonkeyPatch, tmp_path_factory: pytest.TempPathFactory) -> None:
    """A test that records a scan without naming a cache folder writes to a temporary run list, never to the one the
    app shows (VIBESECURE_CACHE_DIR is left alone: integration tests read real scanner binaries from it)."""
    from vibesecure.cli import runs

    folder = tmp_path_factory.mktemp("runs")
    monkeypatch.setattr(runs, "default_cache_dir", lambda: folder)
