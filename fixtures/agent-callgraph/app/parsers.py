def parse_txt(path: str) -> str:
    return path


def parse_md(path: str) -> str:
    return path


PARSERS = {"txt": parse_txt, "md": parse_md}


def parse(kind: str, path: str) -> str:
    return PARSERS[kind](path)
