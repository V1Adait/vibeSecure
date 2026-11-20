"""Ship's opt-in live Supabase check for W13 (docs/decisions.md, 2026-11-20: option B, then counts only, option A).

With the project URL and anon key the person gives, one HEAD request per table named in the repository, as the anon
user: `Prefer: count=exact` and `Range: 0-0`, so no row body ever comes back. Kept: the table, the status and the row
count from `Content-Range`. No row data is read, saved or given to the agent, and the key is never written anywhere.

A table that answers with rows means anyone holding the anon key (which ships in the browser) can read them: W13 fails
and blocks. A count of 0 cannot tell row-level security apart from an empty table, so it never fails the item.
"""

from __future__ import annotations

import re
import urllib.parse

from vibesecure.improve.probe import Fetch, fetch, origin_of
from vibesecure.schema.ship import How, ItemResult, ItemState

TABLE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,62}$")  # a Postgres identifier: nothing else reaches the URL
MAX_TABLES = 200
_RANGE = re.compile(r"/(\d+|\*)\s*$")


def count(base: str, anon_key: str, table: str, get: Fetch = fetch) -> tuple[int | None, int | None]:
    """(status, rows readable as anon) for one table; rows is None when the answer gave no count."""
    r = get(f"{base}/rest/v1/{urllib.parse.quote(table)}?select=*", method="HEAD", headers={
        "apikey": anon_key, "Authorization": f"Bearer {anon_key}", "Prefer": "count=exact", "Range": "0-0",
    })  # fmt: skip
    m = _RANGE.search(r.header("Content-Range") or "")
    rows = int(m.group(1)) if m and m.group(1) != "*" else None
    return r.status, rows


def check(project_url: str, anon_key: str, tables: list[str], get: Fetch = fetch) -> ItemResult:
    """W13's live part. `tables` come from the repository's migrations; any name that is not a plain identifier is
    skipped, and the URL must be the project's own origin (no path is taken from it)."""
    base = origin_of(project_url)
    if not anon_key.strip():
        raise ValueError("give the project's anon key")
    names = sorted({t for t in tables if TABLE.match(t)})[:MAX_TABLES]
    if not names:
        return ItemResult(item="W13", state=ItemState.NOT_CHECKED, reason="no table name to ask about")
    open_, obs, answered = [], [], 0
    for t in names:
        status, rows = count(base, anon_key.strip(), t, get)
        if status is not None:
            answered += 1
        obs.append(f"{t}: {status if status is not None else 'no answer'}" + (f", {rows} rows" if rows is not None else ""))
        if status in (200, 206) and rows:
            open_.append(f"anyone can read {rows} rows of {t}")
    if not answered:
        return ItemResult(item="W13", state=ItemState.NOT_CHECKED, reason="the Supabase project did not answer", observations=obs)
    if open_:
        return ItemResult(item="W13", state=ItemState.FAILED, blocks=True, by=How.SUPABASE, reason="; ".join(open_), observations=obs)
    return ItemResult(item="W13", state=ItemState.PASSED, by=How.SUPABASE,
                      reason="no table returned rows to the anon user (an empty answer cannot tell RLS from an empty table)",
                      observations=obs)  # fmt: skip
