"""User settings, saved in one `settings.json` in the cache dir and read by both the app and the scan.

Values are clamped on the way in and on the way out, so a hand-edited or damaged file can never
give a cap above the ceiling, a negative cap, or an unknown route.
"""

import json
import os
from pathlib import Path

from vibesecure.model.budget import HARD_CAP_USD, MAX_CAP_USD

SETTINGS_FILE = "settings.json"
ROUTES = ("agent", "key", "launch")  # who answers: the coding agent the person prompts (default), their API key, or an agent the app starts
DEFAULTS: dict[str, float | str] = {"scan_cap_usd": HARD_CAP_USD, "chat_cap_usd": 0.50, "chat_route": "agent"}


def _cap(value: object, default: float) -> float:
    if isinstance(value, bool) or not isinstance(value, int | float):
        return default
    if value != value:  # NaN
        return default
    return round(min(max(float(value), 0.0), MAX_CAP_USD), 2)


def clean(raw: object) -> dict[str, float | str]:
    data = raw if isinstance(raw, dict) else {}
    route = data.get("chat_route")
    return {
        "scan_cap_usd": _cap(data.get("scan_cap_usd"), float(DEFAULTS["scan_cap_usd"])),
        "chat_cap_usd": _cap(data.get("chat_cap_usd"), float(DEFAULTS["chat_cap_usd"])),
        "chat_route": route if route in ROUTES else str(DEFAULTS["chat_route"]),
    }


def load_settings(cache_dir: Path) -> dict[str, float | str]:
    try:
        return clean(json.loads((cache_dir / SETTINGS_FILE).read_text(encoding="utf-8")))
    except (OSError, ValueError):
        return clean(None)


def save_settings(cache_dir: Path, changes: object) -> dict[str, float | str]:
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
