"""Which model each part of the red team runs on.

The defaults are the red team's settled models (CLAUDE.md, "Models"). The person can change any of them from the app's
Red team settings page; only what they changed is saved, so a default we change later still reaches everyone who never
touched it. The choice is a name handed to Claude Code's `--model`, so it is checked before it is saved or used.
"""
from __future__ import annotations

import json
import os
import re
from pathlib import Path
from typing import Any

from vibesecure.cache.content_hash_cache import default_cache_dir

FILE = "attack_models.json"

# role -> (label, what it does, default model)
ROLES: dict[str, tuple[str, str, str]] = {
    "orchestrator": ("Orchestrator", "Plans the run, delegates, and decides what counts as proven.", "claude-opus-4-6"),
    "prober": ("Prober", "A subagent that probes one surface with reasoning (access control, injection, agent behaviour).", "claude-sonnet-5-5"),
    "fast-prober": ("Fast prober", "A subagent for cheap, mechanical, high-volume probes.", "claude-haiku-5-5"),
    "checker": ("Coverage checker", "A read-only subagent that checks the evidence behind every category marked covered.", "claude-sonnet-5-5"),
    "routes": ("Route classifier", "Reads the scanned code once to classify each route (chat, agent, retrieval, not AI...).", "claude-sonnet-5-5"),
    "chat": ("Questions about a run", "Answers your questions about a finished red team run.", "claude-sonnet-5-5"),
}
DEFAULTS = {role: spec[2] for role, spec in ROLES.items()}

# Offered in the page's list; the person can still type any other id their Claude Code accepts.
SUGGESTED = ("claude-fable-5-2", "claude-opus-5-5", "claude-opus-4-6", "claude-sonnet-5-5", "claude-haiku-5-5")

# Letters, digits and . _ - only, starting with a letter or digit: it is passed as an argument, so it must never be able
# to look like a flag or carry a space.
_VALID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")


class ModelError(ValueError):
    pass


def valid(model: object) -> bool:
    return isinstance(model, str) and bool(_VALID.match(model))


def _path(cache_dir: Path | None) -> Path:
    return (cache_dir or default_cache_dir()) / FILE


def _saved(cache_dir: Path | None) -> dict[str, str]:
    try:
        data = json.loads(_path(cache_dir).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    if not isinstance(data, dict):
        return {}
    return {r: m for r, m in data.items() if r in ROLES and valid(m) and m != DEFAULTS[r]}


def load(cache_dir: Path | None = None) -> dict[str, str]:
    """The model for every role: the person's choice where they made one, else the default."""
    return {**DEFAULTS, **_saved(cache_dir)}


def save(choice: object, cache_dir: Path | None = None) -> dict[str, str]:
    """Save the person's choices (role -> model). A role left out, empty or set to its default goes back to the default.
    Raises ModelError on an unknown role or a model name that is not a plain id; nothing is saved then."""
    if not isinstance(choice, dict):
        raise ModelError("send a role -> model object")
    keep: dict[str, str] = {}
    for role, model in choice.items():
        if role not in ROLES:
            raise ModelError(f"unknown role: {role}")
        if model in (None, ""):
            continue
        if not valid(model):
            raise ModelError(f"'{str(model)[:40]}' is not a model id (letters, digits, dots, dashes and underscores only)")
        if model != DEFAULTS[role]:
            keep[role] = str(model)
    path = _path(cache_dir)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(keep, indent=1), encoding="utf-8")
    os.replace(tmp, path)
    return load(cache_dir)


def cache_of(out_dir: Path) -> Path | None:
    """The cache folder a red team run folder lives in (<cache>/attacks/<run>), or None for a folder anywhere else."""
    return out_dir.parent.parent if out_dir.parent.name == "attacks" else None


def view(cache_dir: Path | None = None) -> dict[str, Any]:
    """What the settings page shows: each role with its label, default and current model, and the suggested ids."""
    now = load(cache_dir)
    return {
        "roles": [{"role": r, "label": spec[0], "about": spec[1], "default": spec[2], "model": now[r]} for r, spec in ROLES.items()],
        "suggested": list(SUGGESTED),
    }
