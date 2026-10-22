"""Types shared by findings and graph nodes/edges."""

from enum import StrEnum
from typing import Annotated

from pydantic import BaseModel, ConfigDict, Field, model_validator


class Frozen(BaseModel):
    """Base for all schema models: immutable, and unknown fields are errors."""

    model_config = ConfigDict(frozen=True, extra="forbid")


class ResolvedBy(StrEnum):
    STATIC = "static"
    MODEL = "model"
    LIVE = "live"


Confidence = Annotated[float, Field(ge=0.0, le=1.0)]


class SyntaxSpan(Frozen):
    """Exact byte range of a syntax node. node_type is "text_range" for files with no grammar."""

    node_type: str
    start_byte: Annotated[int, Field(ge=0)]
    end_byte: Annotated[int, Field(ge=0)]

    @model_validator(mode="after")
    def _ordered(self) -> "SyntaxSpan":
        if self.end_byte < self.start_byte:
            raise ValueError("end_byte must not be before start_byte")
        return self


class Evidence(Frozen):
    file: str
    start_line: Annotated[int, Field(ge=1)]
    end_line: Annotated[int, Field(ge=1)]
    span: SyntaxSpan | None = None
    extraction_method: str

    @model_validator(mode="after")
    def _ordered(self) -> "Evidence":
        if self.end_line < self.start_line:
            raise ValueError("end_line must not be before start_line")
        return self
