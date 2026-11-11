"""Prompt files: instructions kept in their own file instead of a string in the code.

A file is a prompt when the repo's own code treats it as one, not because of a name we like:

- its type is a prompt format (`.prompt`, `.prompty`), or
- a file that makes a model call names it in a string (`Path("prompts") / "system.md"`,
  `env.get_template("triage.j2")`), and its text reads as instructions (a YAML file also needs a
  prompt-like key, so a settings file that happens to be named is not taken for a prompt).

Each becomes a `Prompt` node whose evidence is the whole file, with the real bytes. Naming is weak
evidence of use: a model call in the same file is linked to the prompt at confidence 0.5, and the
call's "prompt not traced" gap stays. A prompt that only another file loads is found by its type
or not at all. Nothing in a prompt file is followed; it is stored as data, so text such as "ignore
previous instructions" changes nothing.
"""

import re
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import Any

from vibesecure.l0.coverage import classify, package_bin_files
from vibesecure.l1.inventory import is_test_path
from vibesecure.l1.operations import OperationGraph
from vibesecure.schema.evidence import Evidence, ResolvedBy, SyntaxSpan
from vibesecure.schema.graph import Edge, EdgeType, Node, NodeType

PROMPT_TYPES = {".prompt": "prompt", ".prompty": "prompty"}
NAMED_TYPES = {
    ".md": "markdown", ".txt": "text", ".j2": "jinja", ".jinja": "jinja", ".jinja2": "jinja",
    ".mustache": "mustache", ".yaml": "yaml", ".yml": "yaml",
}  # fmt: skip
MODEL_OPERATIONS = frozenset({"llm_call", "agent_run", "embedding"})
MAX_FILE_BYTES = 100_000
MAX_CODE_BYTES = 1_000_000
EXCERPT_CHARS = 2000
MIN_WORDS = 4
NOT_PROMPTS = frozenset({"readme.md", "license.md", "changelog.md", "contributing.md", "security.md", "code_of_conduct.md", "requirements.txt", "robots.txt"})

_QUOTED = re.compile(rb"""(["'`])([^"'`\n]{1,200})\1""")
_YAML_PROMPT_KEY = re.compile(r"(?im)^\s*-?\s*(prompt|system|system_prompt|template|instructions?|messages|role|content)\s*:")
_JINJA_VAR = re.compile(r"\{\{-?\s*([A-Za-z_][\w.]*)")
_JINJA_FOR = re.compile(r"\{%-?\s*for\s+\w+\s+in\s+([A-Za-z_][\w.]*)")
_DOLLAR_VAR = re.compile(r"\$\{([A-Za-z_][\w.]*)\}")
_FIELD_VAR = re.compile(r"(?<![{$])\{([A-Za-z_]\w*)\}(?!\})")


@dataclass
class PromptFileResult:
    nodes: list[Node] = field(default_factory=list)
    edges: list[Edge] = field(default_factory=list)
    prompt_files: int = 0


def prompt_variables(text: str) -> list[str]:
    """Names the template fills in at run time (`{{ question }}`, `${ctx}`, `{history}`): the
    places where outside data can enter the prompt."""
    names: set[str] = set(_JINJA_VAR.findall(text)) | set(_JINJA_FOR.findall(text)) | set(_DOLLAR_VAR.findall(text))
    names |= set(_FIELD_VAR.findall(text))
    return sorted(names)[:30]


def _read(root: Path, rel: str) -> tuple[str, int] | None:
    """(text, size in bytes) of a text file small enough to be a prompt, else None."""
    try:
        data = (root / rel).read_bytes()
    except OSError:
        return None
    if len(data) > MAX_FILE_BYTES or b"\x00" in data:
        return None
    return data.decode("utf-8", errors="replace"), len(data)


def _reads_as_instructions(text: str, kind: str) -> bool:
    if len(text.split()) < MIN_WORDS:
        return False
    return kind != "yaml" or bool(_YAML_PROMPT_KEY.search(text))


def _evidence(file: str, text: str, size: int, method: str) -> Evidence:
    return Evidence(
        file=file, start_line=1, end_line=max(1, text.count("\n") + 1),
        span=SyntaxSpan(node_type="file", start_byte=0, end_byte=size), extraction_method=method,
    )  # fmt: skip


def build_prompt_files(root: Path, files: list[str], operations: OperationGraph) -> PromptFileResult:
    out = PromptFileResult()
    candidates: dict[str, tuple[str, str, int]] = {}  # path -> (kind, text, size)
    typed: set[str] = set()
    kept = package_bin_files(root, files)
    for rel in sorted(files):
        pure = PurePosixPath(rel)
        suffix = pure.suffix.casefold()
        if classify(rel, kept)[0] in ("vendored", "manifest") or is_test_path(rel) or pure.name.casefold() in NOT_PROMPTS:
            continue
        kind = PROMPT_TYPES.get(suffix) or NAMED_TYPES.get(suffix)
        if kind is None:
            continue
        read = _read(root, rel)
        if read is not None and _reads_as_instructions(read[0], kind):
            candidates[rel] = (kind, read[0], read[1])
            if suffix in PROMPT_TYPES:
                typed.add(rel)

    # Files that make model calls, and the calls in each.
    calls: dict[str, list[str]] = defaultdict(list)
    for node in operations.nodes:
        if node.attrs.get("operation") in MODEL_OPERATIONS:
            calls[node.evidence.file].append(node.id)

    by_name: dict[str, list[str]] = defaultdict(list)
    for rel in candidates:
        by_name[PurePosixPath(rel).name].append(rel)
    named: dict[str, tuple[str, int, int, int, bool]] = {}  # prompt file -> (naming file, line, start, end, ambiguous)
    links: list[tuple[str, str, int, int, int, bool]] = []  # (call file, prompt file, line, start, end, ambiguous)
    for code in sorted(calls):
        try:
            data = (root / code).read_bytes()[:MAX_CODE_BYTES]
        except OSError:
            continue
        for m in _QUOTED.finditer(data):
            value = m.group(2).decode("utf-8", errors="replace").replace("\\", "/")
            matches = [
                rel for rel in by_name.get(value.rsplit("/", 1)[-1], [])
                if "/" not in value.strip("./") or rel.endswith(value.lstrip("./"))
            ]  # fmt: skip
            line = data.count(b"\n", 0, m.start()) + 1
            for rel in matches:
                ambiguous = len(matches) > 1
                if any(l[0] == code and l[1] == rel for l in links):
                    continue  # one link per file and prompt; the first place it is named is the evidence
                links.append((code, rel, line, m.start(), m.end(), ambiguous))
                named.setdefault(rel, (code, line, m.start(), m.end(), ambiguous))

    for rel in sorted(typed | set(named)):
        kind, text, size = candidates[rel]
        by_type = rel in typed
        code, line, _start, _end, ambiguous = named.get(rel, ("", 0, 0, 0, False))
        found_by = "prompt file type" if by_type else f"named in {code}:{line}, which makes a model call"
        node_id = f"prompt-file:{rel}"
        attrs: dict[str, Any] = {
            "source": "file", "format": kind, "excerpt": text[:EXCERPT_CHARS], "chars": len(text),
            "variables": prompt_variables(text), "found_by": found_by, "ambiguous_name": ambiguous,
            "owasp_asi": ["ASI01"], "defined_in": rel,
        }  # fmt: skip
        out.nodes.append(
            Node(
                id=node_id, type=NodeType.PROMPT, name=rel, evidence=_evidence(rel, text, size, f"prompt file ({found_by})"),
                confidence=0.8 if by_type else (0.5 if ambiguous else 0.7), resolved_by=ResolvedBy.STATIC, attrs=attrs,
            )
        )
        out.prompt_files += 1
    for code, rel, line, start, end, ambiguous in links:
        for call_id in calls[code]:
            out.edges.append(
                Edge(
                    source=call_id, target=f"prompt-file:{rel}", type=EdgeType.READS_FROM,
                    evidence=Evidence(file=code, start_line=line, end_line=line, span=SyntaxSpan(node_type="string", start_byte=start, end_byte=end),
                                      extraction_method="prompt file named beside a model call"),
                    confidence=0.4 if ambiguous else 0.5, resolved_by=ResolvedBy.STATIC,
                    attrs={"role": "prompt", "linked_by": "file named in the same file as the model call"},
                )
            )  # fmt: skip
    return out
