"""Counted nouns for the messages Improve shows people: "1 key", "2 keys", never "2 key(s)"."""


def count(n: int, one: str, many: str | None = None) -> str:
    return f"{n} {one if n == 1 else (many or one + 's')}"
