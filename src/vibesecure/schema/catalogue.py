"""Check catalogue entry: one YAML file per check in vibesecure/checks/, loaded into this model.

A check is a playbook (D11): a declaration, not code. Its `engine` names the shared engine that runs it:

- `sql`: a read-only path query over the graph returns the candidate rows (`query`).
- `must_pass_through`: for every entry point and every risky operation it can reach, does a check stand
  in front of the operation on every path, so that when the check fails the operation does not run
  (`params`: which operations are checks, which are protected, which paths are public).
- `taint`: outside input reaches a dangerous call with nothing on the way that makes it safe for
  that call (`params`: which calls are dangerous, which dangers matter for each, which trusts count).
- `claim_vs_enforcement`: a rule the prompt states ("never delete", "always confirm first") that
  nothing in the code enforces (`params`: the cue words and what each kind of claim is about).
- `co_occurrence`: a model call that has every one of several conditions at once, such as outside
  content, private data and a way out (`params`: the legs and what counts as evidence for each).
- `facts`: nodes whose stored facts meet a declared condition, such as an agent loop with no step
  limit or a memory store not keyed by user (`params`: node types, conditions, message).

Whatever the engine, the rows that come out are pruned, judged and emitted the same way, and the
playbook carries what the finding needs: standards references, severity, the fix and the question
for the judge.
"""

from typing import Literal

from pydantic import JsonValue, model_validator

from vibesecure.schema.evidence import Frozen
from vibesecure.schema.finding import FixType, Severity


class Reference(Frozen):
    """A standard the check relates to. `edition_verified` is False until a person has checked the id against the published edition."""

    standard: str  # owasp-web-2021, owasp-api-2023, owasp-llm-2025, owasp-agentic-2026, cwe, asvs
    id: str
    title: str = ""
    edition_verified: bool = False


class CheckSpec(Frozen):
    id: str
    title: str
    lane: Literal["app", "ai"]
    category: Literal["security", "reliability"] | None = None  # None: the lane names it
    severity: Severity
    fix_type: FixType
    needs_verification: bool = False
    engine: Literal["sql", "must_pass_through", "taint", "claim_vs_enforcement", "co_occurrence", "facts", "privilege"] = "sql"
    query_language: Literal["sql"] = "sql"
    query: str = ""
    params: dict[str, JsonValue] = {}
    judge_question: str | None = None
    fix_template: str | None = None
    owasp: list[str] = []
    references: list[Reference] = []

    @model_validator(mode="after")
    def _engine_has_what_it_needs(self) -> "CheckSpec":
        if self.engine == "sql" and not self.query.strip():
            raise ValueError(f"{self.id}: an sql check needs a query")
        if self.engine != "sql" and not self.params:
            raise ValueError(f"{self.id}: the {self.engine} engine needs params")
        return self
