# mypy: ignore-errors
from app.parsers import parse


def run_inline() -> str:
    return parse("txt", "a.txt")
