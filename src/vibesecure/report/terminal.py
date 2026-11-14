"""Terminal output of a scan: the verdict. Functions return text; the CLI prints it.

Plain ASCII, so it reads the same in any terminal.
"""

from vibesecure.report.verdict import ScanVerdict


def format_verdict(verdict: ScanVerdict, outputs: list[str]) -> str:
    lines = [f"\nVerdict: {verdict.text}"]
    lines += [f"  did not run: {d}" for d in verdict.did_not_run[:8]]
    if outputs:
        lines.append(f"  written: {', '.join(outputs)}")
    return "\n".join(lines)
