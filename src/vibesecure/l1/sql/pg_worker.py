"""Worker process: parse Postgres SQL with pglast and print the parse trees as JSON.

Run as `python -I pg_worker.py <dir holding the pglast package>` with a JSON object on stdin
({file: sql text}) and a JSON object on stdout ({file: {"tree": ...} or {"error": "..."}}). This
is the only code that touches pglast (GPL-3.0-or-later); the main process never imports it, it
only reads this process's JSON output. Nothing from the scanned repo is executed: the text is
only parsed.
"""

import json
import sys


def main() -> int:
    sys.path.insert(0, sys.argv[1])
    from pglast.parser import parse_sql_json  # type: ignore[import-not-found,unused-ignore]

    out: dict[str, dict[str, object]] = {}
    for name, sql in json.load(sys.stdin).items():
        try:
            out[name] = {"tree": json.loads(parse_sql_json(sql))}
        except Exception as exc:  # a syntax error in one file must not stop the others
            out[name] = {"error": f"{type(exc).__name__}: {exc}"[:300]}
    json.dump(out, sys.stdout)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
