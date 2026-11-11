"""Types shared by the L0 runners, normaliser and coverage reporter."""

from enum import StrEnum

from vibesecure.schema.evidence import Frozen


class ToolStatus(StrEnum):
    OK = "ok"
    NOTHING_TO_SCAN = "nothing_to_scan"
    FAILED = "failed"
    TIMED_OUT = "timed_out"
    UNSUPPORTED = "unsupported"
    DOWNLOAD_FAILED = "download_failed"
    CHECKSUM_MISMATCH = "checksum_mismatch"


# Statuses where the tool produced a trustworthy (possibly empty) result.
RAN = {ToolStatus.OK, ToolStatus.NOTHING_TO_SCAN}


class ToolRun(Frozen):
    """What happened when one scanner was asked to scan. A scan is only complete if all ran."""

    tool: str
    version: str | None = None
    status: ToolStatus
    detail: str | None = None
    duration_s: float = 0.0
    setup_s: float = 0.0  # fetching and verifying the binary, the first time only: not scan time
    scanned_files: list[str] = []
    warnings: list[str] = []
    truncated: bool = False
