"""The check catalogue: one YAML file per check in vibesecure/checks/, each a `CheckSpec` with its path query.

A query is plain SQL over the graph store (tables `nodes` and `edges`, JSON in `data`). It returns
one row per candidate with exactly these columns, in this order:

    subject    TEXT   id of the node the finding is about (its evidence is the finding's location)
    related    TEXT   comma-separated node ids on the path that matter; with the subject they make
                      the finding's stable id, so they must not change with line numbers
    detail     TEXT   one sentence naming the facts that make this row a candidate
    severity   TEXT   critical, high, medium, low or info; NULL uses the check's own
    confidence REAL   0 to 1
    judge      INT    1 when the row is ambiguous and a model should read the code, else 0
"""

from pathlib import Path

import yaml
from pydantic import ValidationError

from vibesecure.schema.catalogue import CheckSpec

COLUMNS = ("subject", "related", "detail", "severity", "confidence", "judge")


class CatalogueError(ValueError):
    """A check file that cannot be loaded. Never skipped silently: a missing check is a missing finding."""


def default_checks_dir() -> Path:
    # The catalogue ships inside the package, like the rule pack (decided 2026-10-28).
    return Path(__file__).resolve().parent.parent / "checks"


def load_catalogue(directory: Path | None = None) -> list[CheckSpec]:
    directory = directory or default_checks_dir()
    specs: list[CheckSpec] = []
    seen: set[str] = set()
    for path in sorted(directory.glob("*.yaml")):
        try:
            data = yaml.safe_load(path.read_text(encoding="utf-8"))
            spec = CheckSpec.model_validate(data)
        except (OSError, yaml.YAMLError, ValidationError) as exc:
            raise CatalogueError(f"{path.name}: {type(exc).__name__}: {str(exc)[:200]}") from exc
        if spec.id in seen:
            raise CatalogueError(f"{path.name}: duplicate check id {spec.id}")
        if spec.id != path.stem:
            raise CatalogueError(f"{path.name}: the file name must be the check id ({spec.id})")
        seen.add(spec.id)
        specs.append(spec)
    return specs


__all__ = ["COLUMNS", "CatalogueError", "default_checks_dir", "load_catalogue"]
