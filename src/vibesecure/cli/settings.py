"""User settings, saved in one `settings.json` in the cache dir and read by the app.

Values are checked on the way in and on the way out, so a hand-edited or damaged file can never
give an unknown route. A route saved by an older version that no longer exists (the API-key route)
falls back to the default.
"""

import json
import os
from pathlib import Path

SETTINGS_FILE = "settings.json"
ROUTES = ("agent", "launch")  # who answers chat questions: the coding agent the person prompts (default), or one the app starts
DEFAULTS: dict[str, str] = {"chat_route": "agent"}


def clean(raw: object) -> dict[str, str]:
    data = raw if isinstance(raw, dict) else {}
    route = data.get("chat_route")
    return {"chat_route": route if route in ROUTES else DEFAULTS["chat_route"]}


def load_settings(cache_dir: Path) -> dict[str, str]:
    try:
        return clean(json.loads((cache_dir / SETTINGS_FILE).read_text(encoding="utf-8")))
    except (OSError, ValueError):
        return clean(None)


def save_settings(cache_dir: Path, changes: object) -> dict[str, str]:
    """Merge the given fields into the saved settings and write them atomically."""
    merged = {**load_settings(cache_dir), **(changes if isinstance(changes, dict) else {})}
    result = clean(merged)
    try:
        cache_dir.mkdir(parents=True, exist_ok=True)
        tmp = cache_dir / (SETTINGS_FILE + ".tmp")
        tmp.write_text(json.dumps(result, indent=2), encoding="utf-8")
        os.replace(tmp, cache_dir / SETTINGS_FILE)
    except OSError:
        pass  # settings are a convenience; a read-only cache dir must not stop the app
    return result
