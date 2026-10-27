"""Helpers shared by the report writers."""

from importlib.metadata import PackageNotFoundError, version

from vibesecure.schema.finding import SEVERITY_RANK, Finding


def tool_version() -> str:
    try:
        return version("vibesecure")
    except PackageNotFoundError:
        return "unknown"


def ordered(findings: list[Finding]) -> list[Finding]:
    """Worst first, then a fixed order so the same scan always writes the same file."""
    return sorted(findings, key=lambda f: (-SEVERITY_RANK[f.severity], f.check_id, f.evidence.file, f.id))
