"""Command-line flags: runtime inputs (P3) read from `argparse` declarations.

`parser.add_argument("--target", required=True)` declares a flag. Each becomes a `RuntimeInput`
node `input:cli:<flag>`, and the function that calls `parse_args()` (or `parse_known_args()`)
gets a `reads_input` edge to it. Which later function reads which `args.target` is not followed:
the edge says the flags are read where they are parsed.

What is recorded per flag: whether it is required, whether it has a default (the default value is
never stored), whether it takes a value, its declared type, whether its values are limited by
`choices`, and whether its name looks like a credential. A secret passed on the command line shows
in the process list and the shell history, so `secret_like` is worth having.

Only `argparse` is read here: it is the standard library's own parser. Libraries that build a
command line from function parameters (click, typer) show up as functions registered with a
library (launch.py), whose parameters are their inputs.
"""

import re
from dataclasses import dataclass, field

from vibesecure.l1.resolve.callgraph import CodeGraph, ExternalCall
from vibesecure.l1.runtime_inputs import _SECRET_LIKE

NO_VALUE_ACTIONS = frozenset({"store_true", "store_false", "store_const", "count", "append_const", "help", "version"})
_QUOTES = re.compile(r"^[rbuRBU]{0,2}(\"\"\"|'''|\"|')(.*)\1$", re.DOTALL)


@dataclass(frozen=True)
class CliFlag:
    name: str  # the longest option string ("--target"), or the positional's name
    names: tuple[str, ...]
    positional: bool
    required: bool
    has_default: bool
    takes_value: bool
    type_text: str
    has_choices: bool
    function: str  # the function that declares it
    file: str
    line: int
    start_byte: int
    end_byte: int

    @property
    def secret_like(self) -> bool:
        return bool(_SECRET_LIKE.search(self.name.lstrip("-")))


@dataclass
class CliInputs:
    flags: list[CliFlag] = field(default_factory=list)
    parsers: dict[str, list[ExternalCall]] = field(default_factory=dict)  # file -> parse_args calls


def _string(source: bytes, start: int, end: int) -> str | None:
    m = _QUOTES.match(source[start:end].decode("utf-8", errors="replace").strip())
    return m.group(2) if m else None


def find_cli_flags(cg: CodeGraph) -> CliInputs:
    out = CliInputs()
    for x in cg.externals:
        if not x.symbol.startswith("argparse."):
            continue
        pf = cg.parsed.get(x.file)
        if x.symbol.endswith((".parse_args", ".parse_known_args")):
            out.parsers.setdefault(x.file, []).append(x)
            continue
        site = cg.site_index.get((x.file, x.end_byte))
        if not x.symbol.endswith(".add_argument") or site is None or pf is None:
            continue
        plain = [a for a in site.arguments if a.keyword is None]
        names = tuple(s for a in plain if (s := _string(pf.source, a.value.start_byte, a.value.end_byte)))
        if not names:
            continue
        keyword = {a.keyword: a for a in site.arguments if a.keyword}
        literal = lambda key: (_string(pf.source, keyword[key].value.start_byte, keyword[key].value.end_byte) if key in keyword else None)  # noqa: E731
        positional = not names[0].startswith("-")
        action = literal("action") or ""
        nargs = (literal("nargs") or (keyword["nargs"].value.text if "nargs" in keyword else "")).strip("'\"")
        required = keyword["required"].value.text.strip() == "True" if "required" in keyword else (positional and nargs not in ("?", "*"))
        out.flags.append(CliFlag(
            name=max(names, key=len), names=names, positional=positional, required=required, has_default="default" in keyword,
            takes_value=action not in NO_VALUE_ACTIONS, type_text=keyword["type"].value.text[:40] if "type" in keyword else "",
            has_choices="choices" in keyword, function=x.caller, file=x.file, line=x.start_line, start_byte=x.start_byte, end_byte=x.end_byte,
        ))  # fmt: skip
    out.flags.sort(key=lambda f: (f.file, f.start_byte))
    return out
