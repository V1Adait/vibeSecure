"""Parse source files into syntax trees with tree-sitter (text only: nothing is executed or imported)."""

from collections.abc import Iterator
from dataclasses import dataclass
from functools import cache
from pathlib import PurePosixPath

import tree_sitter_javascript as ts_javascript
import tree_sitter_python as ts_python
import tree_sitter_typescript as ts_typescript
from tree_sitter import Language, Node, Parser

LANGUAGE_BY_SUFFIX = {
    ".py": "python", ".pyi": "python",
    ".ts": "typescript", ".mts": "typescript", ".cts": "typescript",
    ".tsx": "tsx",
    ".js": "javascript", ".jsx": "javascript", ".mjs": "javascript", ".cjs": "javascript",
}  # fmt: skip

JS_FAMILY = {"javascript", "typescript", "tsx"}


@cache
def _language(name: str) -> Language:
    if name == "python":
        return Language(ts_python.language())
    if name == "typescript":
        return Language(ts_typescript.language_typescript())
    if name == "tsx":
        return Language(ts_typescript.language_tsx())
    if name == "javascript":
        return Language(ts_javascript.language())
    raise ValueError(f"no grammar for {name}")


def language_for(path: str) -> str | None:
    return LANGUAGE_BY_SUFFIX.get(PurePosixPath(path).suffix.casefold())


@dataclass(frozen=True)
class ParsedFile:
    path: str
    language: str
    source: bytes
    root: Node

    def text(self, node: Node) -> str:
        return self.source[node.start_byte : node.end_byte].decode("utf-8", errors="replace")

    @property
    def has_errors(self) -> bool:
        return self.root.has_error


def parse_source(path: str, source: bytes, language: str | None = None) -> ParsedFile | None:
    language = language or language_for(path)
    if language is None:
        return None
    tree = Parser(_language(language)).parse(source)
    return ParsedFile(path=path, language=language, source=source, root=tree.root_node)


def walk(node: Node) -> Iterator[Node]:
    """Every node under (and including) `node`, depth first, without recursion."""
    stack = [node]
    while stack:
        current = stack.pop()
        yield current
        stack.extend(reversed(current.children))


def ancestors(node: Node) -> Iterator[Node]:
    parent = node.parent
    while parent is not None:
        yield parent
        parent = parent.parent
