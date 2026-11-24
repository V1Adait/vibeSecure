"""Ship's read-only probes: the deployed URL (W4 to W10) and the live Supabase row count (W13). Each runs against a local
stand-in server; no test reaches the network. They check what is decided: only the given origin, GET or HEAD with no
body, nothing followed off the origin, and no body, cookie value or key kept in a result."""

from __future__ import annotations

import threading
from collections.abc import Callable, Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from vibesecure.improve import probe, supabase
from vibesecure.schema.ship import How, ItemResult, ItemState

SECRET = "sk_live_DO_NOT_LEAK_123"

Route = Callable[[BaseHTTPRequestHandler], tuple[int, dict[str, str] | list[tuple[str, str]], bytes]]


@pytest.fixture
def site() -> Iterator[Callable[[Route], tuple[str, list[tuple[str, str, str, int]]]]]:
    servers: list[ThreadingHTTPServer] = []

    def start(route: Route) -> tuple[str, list[tuple[str, str, str, int]]]:
        seen: list[tuple[str, str, str, int]] = []

        class H(BaseHTTPRequestHandler):
            def _do(self) -> None:
                seen.append((self.command, self.headers.get("Host") or "", self.path, int(self.headers.get("Content-Length") or 0)))
                status, headers, body = route(self)
                self.send_response(status)
                for k, v in headers.items() if isinstance(headers, dict) else headers:
                    self.send_header(k, v)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                if self.command != "HEAD":
                    self.wfile.write(body)

            do_GET = do_HEAD = do_POST = do_OPTIONS = _do

            def log_message(self, *a: object) -> None:
                pass

        srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
        servers.append(srv)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        return f"http://127.0.0.1:{srv.server_address[1]}", seen

    yield start
    for s in servers:
        s.shutdown()
        s.server_close()


def _by_item(results: list[ItemResult]) -> dict[str, ItemResult]:
    return {r.item: r for r in results}


def _leaky(h: BaseHTTPRequestHandler) -> tuple[int, list[tuple[str, str]], bytes]:
    path = h.path.split("?")[0]
    origin = h.headers.get("Origin")
    cors = [("Access-Control-Allow-Origin", origin), ("Access-Control-Allow-Credentials", "true")] if origin else []
    if path == "/":
        return 200, [("Content-Type", "text/html"), ("Set-Cookie", f"session={SECRET}; Path=/"), *cors], \
            b'<html><script src="/static/app.js"></script><script src="https://cdn.example/x.js"></script></html>'
    if path == "/.env":
        return 200, [], f"STRIPE_KEY={SECRET}\n".encode()
    if path == "/static/app.js.map":
        return 200, [], b'{"version":3,"mappings":"AAAA"}'
    if path.startswith("/vibesecure-missing-"):
        return 500, [], b"Traceback (most recent call last):\n  File \"app.py\", line 3"
    return 404, [], b"not found"


def _hardened(h: BaseHTTPRequestHandler) -> tuple[int, list[tuple[str, str]], bytes]:
    # an SPA that answers every path with its home page: a 200 alone must never count as exposed
    return 200, [
        ("Content-Type", "text/html"), ("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'"),
        ("X-Content-Type-Options", "nosniff"), ("Set-Cookie", "sid=abc; HttpOnly; SameSite=Lax; Path=/"),
    ], b'<html><script src="/assets/main.js"></script><div id="root"></div></html>'


def test_a_leaky_site_fails_each_check_and_no_body_or_cookie_value_is_kept(site) -> None:  # type: ignore[no-untyped-def]
    url, seen = site(_leaky)
    r = _by_item(probe.probe(url + "/some/page?x=1"))
    assert r["W4"].state is ItemState.FAILED and r["W4"].blocks  # plain HTTP
    assert r["W5"].state is ItemState.FAILED and not r["W5"].blocks  # warns
    assert r["W6"].state is ItemState.FAILED and "echoes" in r["W6"].reason and r["W6"].blocks
    assert r["W7"].state is ItemState.FAILED and "session lacks httponly, samesite" in r["W7"].reason
    assert r["W8"].state is ItemState.FAILED and "/.env" in r["W8"].reason
    assert r["W9"].state is ItemState.FAILED and "/static/app.js.map" in r["W9"].reason
    assert r["W10"].state is ItemState.FAILED and "Python traceback" in r["W10"].reason
    assert all(x.by is How.URL for x in r.values())
    assert SECRET not in "".join(x.model_dump_json() for x in r.values())
    # only this origin (the CDN script is never asked for), only GET or HEAD, never a body
    host = url.split("://", 1)[1]
    assert {h for _, h, _, _ in seen} == {host}
    assert {m for m, _, _, _ in seen} <= {"GET", "HEAD"} and all(n == 0 for *_, n in seen)
    assert not any("x.js" in p for _, _, p, _ in seen)


def test_an_spa_that_answers_every_path_is_not_called_exposed(site) -> None:  # type: ignore[no-untyped-def]
    url, _ = site(_hardened)
    r = _by_item(probe.probe(url))
    assert r["W5"].state is ItemState.PASSED  # plain HTTP: HSTS is not asked for
    assert r["W6"].state is ItemState.PASSED
    assert r["W7"].state is ItemState.PASSED  # Secure is required only over HTTPS
    assert r["W8"].state is ItemState.PASSED
    assert r["W9"].state is ItemState.PASSED  # main.js.map answered with the home page, not a map
    assert r["W10"].state is ItemState.PASSED


def test_a_site_that_does_not_answer_is_not_checked_never_passed() -> None:
    r = _by_item(probe.probe("http://127.0.0.1:9"))
    assert {x.state for x in r.values()} == {ItemState.NOT_CHECKED}


def test_redirects_off_the_origin_are_never_followed() -> None:
    asked: list[str] = []

    def get(url: str, method: str = "GET", headers: dict[str, str] | None = None) -> probe.Response:
        asked.append(url)
        if url == "https://app.example/":
            return probe.Response(url, 302, [("Location", "https://evil.example/")])
        return probe.Response(url, 404)

    probe.probe("https://app.example", get=get)
    assert not any("evil.example" in u for u in asked)
    assert {u.split("/")[2] for u in asked} == {"app.example"}


def test_https_passes_w4_only_when_plain_http_redirects_to_it() -> None:
    def site_with(plain: probe.Response) -> ItemResult:
        def get(url: str, method: str = "GET", headers: dict[str, str] | None = None) -> probe.Response:
            return plain if url.startswith("http://") else probe.Response(url, 200)
        return _by_item(probe.probe("https://app.example", get=get))["W4"]

    assert site_with(probe.Response("http://app.example/", 301, [("Location", "https://app.example/")])).state is ItemState.PASSED
    assert site_with(probe.Response("http://app.example/", 200)).state is ItemState.FAILED
    assert site_with(probe.Response("http://app.example/", None, error="refused")).state is ItemState.PASSED


@pytest.mark.parametrize("bad", ["ftp://x", "https://user:pw@app.example", "app.example", "javascript:alert(1)"])
def test_only_an_http_origin_is_probed(bad: str) -> None:
    with pytest.raises(ValueError):
        probe.origin_of(bad)


def test_supabase_counts_rows_without_reading_them_and_keeps_no_key(site) -> None:  # type: ignore[no-untyped-def]
    def route(h: BaseHTTPRequestHandler) -> tuple[int, dict[str, str], bytes]:
        assert h.headers.get("Prefer") == "count=exact" and h.headers.get("Range") == "0-0"
        table = h.path.split("?")[0].rsplit("/", 1)[1]
        rows = {"profiles": 1204, "notes": 0}.get(table)
        if rows is None:
            return 401, {}, b""
        return 206 if rows else 200, {"Content-Range": f"0-0/{rows}" if rows else "*/0"}, b""

    url, seen = site(route)
    key = "eyJhbGciOiJIUzI1NiJ9.anon.key"
    res = supabase.check(url + "/ignored/path", key, ["profiles", "notes", "secrets", "bad;name", "../x"])
    assert res.state is ItemState.FAILED and res.blocks and res.by is How.SUPABASE
    assert res.reason == "anyone can read 1204 rows of profiles"
    assert {m for m, *_ in seen} == {"HEAD"}
    assert sorted(p.split("?")[0] for _, _, p, _ in seen) == ["/rest/v1/notes", "/rest/v1/profiles", "/rest/v1/secrets"]
    assert key not in res.model_dump_json()


def test_supabase_with_no_rows_readable_passes_and_without_tables_is_not_checked(site) -> None:  # type: ignore[no-untyped-def]
    url, _ = site(lambda h: (200, {"Content-Range": "*/0"}, b""))
    assert supabase.check(url, "k", ["profiles"]).state is ItemState.PASSED
    assert supabase.check(url, "k", ["not valid"]).state is ItemState.NOT_CHECKED
    with pytest.raises(ValueError):
        supabase.check(url, " ", ["profiles"])


def test_a_chain_this_machine_cannot_verify_is_not_checked_but_a_bad_certificate_fails() -> None:
    def w4(error: str) -> ItemResult:
        return probe.probe("https://app.example", get=lambda url, **kw: probe.Response(url, None, error=error))[0]

    local = w4("SSLCertVerificationError: [SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed: unable to get local issuer certificate")
    assert local.item == "W4" and local.state is ItemState.NOT_CHECKED and not local.blocks
    for bad in ("SSLCertVerificationError: certificate has expired", "SSLCertVerificationError: Hostname mismatch"):
        failed = w4(bad)
        assert failed.state is ItemState.FAILED and failed.blocks
