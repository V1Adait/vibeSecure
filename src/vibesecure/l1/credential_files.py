"""Credentials the project writes to a file in the user's home folder (an API key saved by a `login` or `set-key` command).

A file written under the home folder with default permissions can be read by other users of the machine
and by anything that backs it up. This stage looks at each source file, not at values: a file counts when it

- builds a path under the home folder (`Path.home()`, `expanduser`, `os.homedir()`),
- writes a file, and
- handles something named like a credential (key, token, secret, password).

It records whether the file also sets restrictive permissions (`chmod`, `0o600`). It makes one Credential
node per such file, with the exact write call as its span. The match is on names and shapes, so the check
built on it asks for verification: a file that only writes a log under the home folder and mentions a token
elsewhere would match. Values are never read or stored.
"""

import re
from pathlib import Path

from vibesecure.l0.coverage import classify, package_bin_files
from vibesecure.l1.inventory import MAX_FILE_BYTES, is_test_path, looks_generated
from vibesecure.l1.untrusted import code_without_comments
from vibesecure.schema.evidence import Evidence, ResolvedBy, SyntaxSpan
from vibesecure.schema.graph import Node, NodeType

HOME = re.compile(r"Path\.home\(\)|expanduser\(|os\.homedir\(\)|homedir\(\)|\$HOME|os\.path\.expanduser")
WRITE = re.compile(r"\.write_text\(|\.write_bytes\(|\bopen\([^)\n]*[\"'][wa]b?[\"']|writeFileSync\(|writeFile\(|appendFileSync\(")
CREDENTIAL_WORD = re.compile(r"(api_?key|apikey|access_?token|auth_?token|\btoken\b|secret|password|passwd|credential|\b(set|get|save|store|remove|load)_keys?\b)", re.IGNORECASE)
PERMISSIONS = re.compile(r"chmod\(|\.chmod\b|0o[0-7]{3}|\bmode\s*[:=]\s*0o|umask\(|fs\.chmod|chmodSync")
MAX_PER_FILE = 1


def find_credential_files(root: Path, files: list[str]) -> list[Node]:
    out: list[Node] = []
    kept = package_bin_files(root, files)
    for f in files:
        kind, language = classify(f, kept)
        if kind != "code" or language not in ("python", "typescript", "javascript") or is_test_path(f):
            continue
        try:
            data = (root / f).read_bytes()
        except OSError:
            continue
        if len(data) > MAX_FILE_BYTES or looks_generated(data):
            continue
        text = data.decode("utf-8", errors="replace")
        code = code_without_comments(text)
        if not (HOME.search(code) and CREDENTIAL_WORD.search(code)):
            continue
        write = WRITE.search(text)
        if write is None or not WRITE.search(code):
            continue
        start = len(text[: write.start()].encode("utf-8"))
        end = len(text[: write.end()].encode("utf-8"))
        line = text.count("\n", 0, write.start()) + 1
        ev = Evidence(file=f, start_line=line, end_line=line, span=SyntaxSpan(node_type="text_range", start_byte=start, end_byte=end),
                      extraction_method="a file written under the home folder by code that handles credentials")  # fmt: skip
        out.append(Node(
            id=f"credential-file:{f}", type=NodeType.CREDENTIAL, name=f"credentials saved to a file ({f})", evidence=ev, confidence=0.5, resolved_by=ResolvedBy.STATIC,
            attrs={"kind": "stored_in_file", "location": "home folder", "restrictive_permissions": bool(PERMISSIONS.search(code)), "owasp_asi": ["ASI03"]},
        ))  # fmt: skip
    return out[: 200 * MAX_PER_FILE]


__all__ = ["find_credential_files"]
