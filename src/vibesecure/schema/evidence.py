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
    """Exact span of a syntax node or matched text.

    node_type is "text_range" for files with no grammar. Tools that report columns but not byte
    offsets (Gitleaks) fill start_col/end_col instead of the byte offsets; at least one pair is
    required.
    """

    node_type: str
    start_byte: Annotated[int, Field(ge=0)] | None = None
    end_byte: Annotated[int, Field(ge=0)] | None = None
    start_col: Annotated[int, Field(ge=1)] | None = None
    end_col: Annotated[int, Field(ge=1)] | None = None

    @model_validator(mode="after")
    def _ordered(self) -> "SyntaxSpan":
        has_bytes = self.start_byte is not None and self.end_byte is not None
        has_cols = self.start_col is not None and self.end_col is not None
        if not (has_bytes or has_cols):
            raise ValueError("a span needs a byte range or a column range")
        if (self.start_byte is None) != (self.end_byte is None):
            raise ValueError("start_byte and end_byte must be set together")
        if (self.start_col is None) != (self.end_col is None):
            raise ValueError("start_col and end_col must be set together")
        if has_bytes and self.end_byte < self.start_byte:  # type: ignore[operator]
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
