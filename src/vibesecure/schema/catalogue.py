"""Check catalogue entry: one YAML file per check in vibesecure/checks/, loaded into this model."""

from typing import Literal

from vibesecure.schema.evidence import Frozen
from vibesecure.schema.finding import FixType, Severity


class CheckSpec(Frozen):
    id: str
    title: str
    lane: Literal["app", "ai"]
    severity: Severity
    fix_type: FixType
    needs_verification: bool = False
    query_language: Literal["sql"] = "sql"
    query: str
    judge_question: str | None = None
    fix_template: str | None = None
    owasp: list[str] = []
