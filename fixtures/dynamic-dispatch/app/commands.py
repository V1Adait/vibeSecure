def cmd_search(query: str) -> str:
    return f"results for {query}"


def cmd_delete(row_id: str) -> str:
    return f"deleted {row_id}"


def helper(value: str) -> str:
    return value.strip()
