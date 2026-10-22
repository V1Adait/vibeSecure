import pytest
from pydantic import ValidationError

from tests.helpers import evidence, finding
from vibesecure.schema.catalogue import CheckSpec
from vibesecure.schema.evidence import Evidence
from vibesecure.schema.finding import Finding, FixType, Severity


def test_finding_id_unchanged_when_lines_shift() -> None:
    assert finding(start_line=5).id == finding(start_line=500).id


def test_finding_id_changes_with_node_identity() -> None:
    assert finding(node_ids=["a"]).id != finding(node_ids=["b"]).id


def test_finding_requires_matching_id() -> None:
    data = finding().model_dump()
    data["id"] = "wrong"
    with pytest.raises(ValidationError):
        Finding.model_validate(data)


def test_finding_requires_syntax_span() -> None:
    data = finding().model_dump()
    data["evidence"]["span"] = None
    with pytest.raises(ValidationError):
        Finding.model_validate(data)


def test_finding_requires_fix_type() -> None:
    data = finding().model_dump()
    del data["fix_type"]
    with pytest.raises(ValidationError):
        Finding.model_validate(data)


def test_unknown_fields_rejected() -> None:
    data = finding().model_dump()
    data["surprise"] = 1
    with pytest.raises(ValidationError):
        Finding.model_validate(data)


def test_confidence_bounds() -> None:
    data = finding().model_dump()
    data["confidence"] = 1.5
    with pytest.raises(ValidationError):
        Finding.model_validate(data)


def test_evidence_line_order() -> None:
    with pytest.raises(ValidationError):
        Evidence(file="f", start_line=5, end_line=2, extraction_method="x")
    assert evidence().end_line >= evidence().start_line


def test_catalogue_requires_fix_type() -> None:
    base = {"id": "c", "title": "t", "lane": "app", "severity": Severity.HIGH, "query": "SELECT 1"}
    with pytest.raises(ValidationError):
        CheckSpec.model_validate(base)
    assert CheckSpec.model_validate({**base, "fix_type": FixType.GUIDANCE}).fix_type == "guidance"
