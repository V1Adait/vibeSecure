"""The arguments a call is given, for the checks that ask "was this called with `shell=True`?".

Each argument of a labelled call is recorded by position or keyword with what kind of expression
it is. A literal also gets its value, so `verify=False`, `shell=True`, `timeout=None`,
`allow_dangerous_deserialization=True` and `model="gpt-4o"` can be read from the graph without
reopening the file. Anything else is a `name` (a plain variable) or an `expression`, and its text
is not stored.

Secrets are not stored. A string is kept only when it is short, is not given under a keyword that
names a credential, and does not look like a token or key (a long run of letters, digits and
symbols with no spaces, a known key prefix, a URL with a user name in it, or a `password=...` pair);
otherwise the value is replaced by `<redacted>`.
"""

import re
from typing import Final

from pydantic import JsonValue

from vibesecure.l1.resolve.structure import Argument, CallSite

MAX_ARGUMENTS = 12
MAX_STRING = 80
REDACTED: Final = "<redacted>"

_SECRET_KEYWORD = re.compile(r"(key|token|secret|password|passwd|credential|private|auth|dsn|bearer|signature|cookie)", re.IGNORECASE)
_TOKEN_SHAPE = re.compile(r"^[A-Za-z0-9_\-+/=.:~]{20,}$")  # no spaces, long: a key, a token, a hash, a URL with a secret in it
_KEY_PREFIX = re.compile(r"^(sk-|sk_|pk_|rk_|ghp_|gho_|ghs_|github_pat_|glpat-|xox[abprs]-|AKIA|ASIA|AIza|eyJ|ya29\.|Bearer |Basic )")
_URL_USERINFO = re.compile(r"://[^/\s]*@")  # https://user:pass@host
_SECRET_PAIR = re.compile(r"(password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key)\s*[=:]", re.IGNORECASE)
_QUOTE_PREFIX = re.compile(r"^[rbfuRBFU]{0,3}(\"\"\"|'''|\"|'|`)")
_QUOTE_SUFFIX = re.compile(r"(\"\"\"|'''|\"|'|`)$")

_FSTRING = re.compile(r"^[rRbBuU]{0,2}[fF][\"']")

_NUMBERS = frozenset({"integer", "float", "number"})
_BOOLS = {"true": True, "false": False, "True": True, "False": False}
_NONES = frozenset({"none", "None", "null", "undefined"})
_STRINGS = frozenset({"string", "concatenated_string"})
_CONTAINERS = {"list": "list", "tuple": "list", "set": "list", "array": "list", "dictionary": "object", "object": "object"}


def _unquote(text: str) -> str:
    return _QUOTE_SUFFIX.sub("", _QUOTE_PREFIX.sub("", text.strip(), count=1), count=1)


def _string_value(keyword: str | None, text: str) -> str:
    value = _unquote(text)
    if keyword is not None and _SECRET_KEYWORD.search(keyword):
        return REDACTED
    if len(value) > MAX_STRING or _TOKEN_SHAPE.match(value) or _KEY_PREFIX.match(value) or _URL_USERINFO.search(value) or _SECRET_PAIR.search(value):
        return REDACTED
    return value


def describe(arg: Argument, position: int | None, source: bytes | None = None) -> dict[str, JsonValue]:
    """One argument: where it is, what kind of expression, and the value when it is a literal.

    `source` is the file's bytes: the call graph squashes the spaces out of expression text, so a
    string literal is read again from the file to keep its spaces (a sentence is not a token)."""
    v = arg.value
    text = source[v.start_byte : v.end_byte].decode("utf-8", errors="replace") if source is not None and v.type in _STRINGS | {"template_string"} else v.text
    entry: dict[str, JsonValue] = {"keyword": arg.keyword} if arg.keyword not in (None, "*", "**") else {"position": position}
    if arg.keyword in ("*", "**"):
        return {**entry, "kind": "unpacked"}
    if v.type in _STRINGS or (v.type == "template_string" and "${" not in text):
        entry.update(kind="literal", value_type="string", value=_string_value(arg.keyword, text))
        if v.type == "string" and "{" in text and _FSTRING.match(text.lstrip()):
            entry.update(kind="expression", value_type="fstring")  # interpolated: not a literal
            entry.pop("value", None)
    elif v.type in _NUMBERS:
        entry.update(kind="literal", value_type="number", value=v.text.strip()[:30])
    elif v.text.strip() in _BOOLS and v.type.lower() in ("true", "false"):
        entry.update(kind="literal", value_type="bool", value=_BOOLS[v.text.strip()])
    elif v.type in _NONES or v.text.strip() in _NONES:
        entry.update(kind="literal", value_type="none")
    elif v.type in _CONTAINERS:
        entry.update(kind="literal", value_type=_CONTAINERS[v.type])
    elif v.type in ("identifier", "shorthand_property_identifier"):
        entry.update(kind="name")
    elif v.type == "definition":
        entry.update(kind="function")
    else:
        entry.update(kind="expression")
    return entry


def call_arguments(site: CallSite, source: bytes | None = None) -> list[dict[str, JsonValue]]:
    """Every argument of the call, then the properties of its options object (JS/TS), capped."""
    out: list[dict[str, JsonValue]] = []
    position = 0
    for a in site.arguments:
        out.append(describe(a, position if a.keyword is None else None, source))
        position += a.keyword is None
    for a in site.options:
        entry = describe(a, None, source)
        entry["in"] = "options"
        out.append(entry)
    return out[:MAX_ARGUMENTS]
