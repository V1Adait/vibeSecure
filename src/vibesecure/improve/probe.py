"""Ship's read-only probe of the deployed URL (docs/decisions.md and the network policy, 2026-11-20).

Only the origin the person gave is asked, plus `http://` on the same host for W4's redirect check. Every request is a
plain GET or HEAD with no payload and no body; redirects are recorded, never followed; at most a few kilobytes of any
answer are read, and no body is kept: a result holds only status codes, header names and values that are about the
site's configuration, cookie names with their flags (never their values), and which signature matched. What the site
sends is data, never instructions. Stdlib only (urllib, html.parser).

Items settled here: W4 HTTPS, W5 security headers, W6 CORS, W7 cookie flags, W8 exposed files and debug paths, W9 source
maps, W10 stack traces on error pages. W5, W6 and W7 fall back to the code (step 4) when no URL is given.
"""

from __future__ import annotations

import re
import secrets
import ssl
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass, field
from html.parser import HTMLParser

from vibesecure.improve.checklist import BY_ID
from vibesecure.schema.ship import How, ItemResult, ItemState, Severity

TIMEOUT = 10.0
READ_BYTES = 64 * 1024  # enough for a home page's script tags and an error page's first lines
PROBE_ORIGIN = "https://vibesecure-cors-probe.invalid"  # a host that can never exist (RFC 2606), sent as Origin for W6
USER_AGENT = "vibesecure-ship-probe"


@dataclass
class Response:
    url: str
    status: int | None  # None: no answer (refused, timed out, TLS failed)
    headers: list[tuple[str, str]] = field(default_factory=list)
    body: bytes = b""  # the first READ_BYTES only; used to match a signature, never stored
    error: str | None = None

    def header(self, name: str) -> str | None:
        name = name.lower()
        return next((v for k, v in self.headers if k.lower() == name), None)

    def all(self, name: str) -> list[str]:
        name = name.lower()
        return [v for k, v in self.headers if k.lower() == name]


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[no-untyped-def]
        return None  # the 3xx comes back as an answer of its own; nothing is followed


_OPENER = urllib.request.build_opener(_NoRedirect, urllib.request.HTTPSHandler(context=ssl.create_default_context()))


def fetch(url: str, method: str = "GET", headers: dict[str, str] | None = None) -> Response:
    """One request with no body. A 4xx or 5xx is an answer, not an error; only no answer at all is."""
    req = urllib.request.Request(url, method=method, headers={"User-Agent": USER_AGENT, **(headers or {})})
    try:
        with _OPENER.open(req, timeout=TIMEOUT) as resp:
            return Response(url, resp.status, list(resp.headers.items()), resp.read(READ_BYTES) if method != "HEAD" else b"")
    except urllib.error.HTTPError as err:
        body = b""
        try:
            body = err.read(READ_BYTES) if method != "HEAD" else b""
        except OSError:
            pass
        return Response(url, err.code, list(err.headers.items()) if err.headers else [], body)
    except (urllib.error.URLError, OSError, ValueError) as err:
        reason = getattr(err, "reason", err)
        return Response(url, None, error=f"{type(reason).__name__}: {str(reason)[:200]}")


Fetch = Callable[..., Response]


def origin_of(url: str) -> str:
    """The origin to probe, or ValueError: http(s) only, no credentials in the URL, a host."""
    u = urllib.parse.urlsplit(url.strip())
    if u.scheme not in ("http", "https") or not u.hostname or u.username or u.password:
        raise ValueError("give the deployed app's address as http(s)://host")
    return f"{u.scheme}://{u.netloc}"


def _result(item: str, state: ItemState, reason: str, observations: list[str]) -> ItemResult:
    blocks = state is ItemState.FAILED and BY_ID[item].severity is Severity.BLOCKS
    by = None if state is ItemState.NOT_CHECKED else How.URL
    return ItemResult(item=item, state=state, blocks=blocks, by=by, reason=reason, observations=observations)


_LOCAL_TRUST = "unable to get local issuer certificate"  # OpenSSL verify code 20


def _w4(origin: str, home: Response, get: Fetch) -> ItemResult:
    if home.status is None:
        if home.error and _LOCAL_TRUST in home.error:
            # This machine could not build the chain to a root it trusts. That says as much about this machine (a root
            # the OS has not installed yet, a proxy) as about the site, so it is never a blocker on its own.
            return _result("W4", ItemState.NOT_CHECKED,
                           "this machine could not verify the site's certificate chain; open the site in a browser to check", [home.error])  # fmt: skip
        if home.error and ("SSL" in home.error or "Certificate" in home.error):
            return _result("W4", ItemState.FAILED, "the HTTPS certificate was refused", [home.error])
        return _result("W4", ItemState.NOT_CHECKED, "the site did not answer", [home.error] if home.error else [])
    u = urllib.parse.urlsplit(origin)
    if u.scheme != "https":
        return _result("W4", ItemState.FAILED, "the deployed address is plain HTTP", [f"{origin} answered {home.status}"])
    plain = get(f"http://{u.hostname}/")
    if plain.status is None:
        return _result("W4", ItemState.PASSED, "HTTPS works and plain HTTP does not answer", ["http:// gave no answer"])
    to = plain.header("Location") or ""
    if plain.status in (301, 302, 303, 307, 308) and urllib.parse.urlsplit(to).scheme == "https":
        return _result("W4", ItemState.PASSED, "plain HTTP redirects to HTTPS", [f"http:// answered {plain.status} to https"])
    return _result("W4", ItemState.FAILED, "plain HTTP is served without a redirect to HTTPS", [f"http:// answered {plain.status}"])


def _w5(origin: str, home: Response) -> ItemResult:
    if home.status is None:
        return _result("W5", ItemState.NOT_CHECKED, "the site did not answer", [])
    csp = home.header("Content-Security-Policy") or ""
    seen = {
        "Content-Security-Policy": bool(csp),
        "frame-ancestors (CSP) or X-Frame-Options": "frame-ancestors" in csp or bool(home.header("X-Frame-Options")),
        "X-Content-Type-Options: nosniff": (home.header("X-Content-Type-Options") or "").strip().lower() == "nosniff",
    }
    if origin.startswith("https://"):
        seen["Strict-Transport-Security"] = bool(home.header("Strict-Transport-Security"))
    missing = [k for k, ok in seen.items() if not ok]
    obs = [f"{k}: {'set' if ok else 'missing'}" for k, ok in seen.items()]
    if missing:
        return _result("W5", ItemState.FAILED, "missing: " + ", ".join(missing), obs)
    return _result("W5", ItemState.PASSED, "the security headers are set", obs)


def _w6(origin: str, get: Fetch) -> ItemResult:
    r = get(origin + "/", headers={"Origin": PROBE_ORIGIN})
    if r.status is None:
        return _result("W6", ItemState.NOT_CHECKED, "the site did not answer", [])
    acao = (r.header("Access-Control-Allow-Origin") or "").strip()
    creds = (r.header("Access-Control-Allow-Credentials") or "").strip().lower() == "true"
    obs = [f"Access-Control-Allow-Origin: {acao or '(none)'}", f"Access-Control-Allow-Credentials: {'true' if creds else '(none)'}"]
    if acao == PROBE_ORIGIN:
        return _result("W6", ItemState.FAILED, "CORS echoes any request's origin" + (" with credentials" if creds else ""), obs)
    if acao == "*" and creds:
        return _result("W6", ItemState.FAILED, "CORS allows any origin with credentials", obs)
    return _result("W6", ItemState.PASSED, "CORS does not trust an unknown origin", obs)


_SESSIONISH = re.compile(r"sess|sid|auth|token|jwt|login|remember", re.I)


def _w7(origin: str, answers: list[Response]) -> ItemResult:
    cookies: dict[str, set[str]] = {}
    for r in answers:
        for raw in r.all("Set-Cookie"):
            name, _, rest = raw.partition("=")
            flags = {p.strip().split("=", 1)[0].lower() for p in rest.split(";")[1:]}
            cookies[name.strip()] = flags
    if not cookies:
        return _result("W7", ItemState.NOT_CHECKED, "no cookie was set on the pages probed (the code is read instead)", [])
    need = ["httponly", "samesite"] + (["secure"] if origin.startswith("https://") else [])
    obs, bad = [], []
    for name, flags in sorted(cookies.items()):
        lacking = [f for f in need if f not in flags]
        obs.append(f"{name}: " + (", ".join(sorted(flags & {"secure", "httponly", "samesite"})) or "no flags"))
        if lacking and _SESSIONISH.search(name):
            bad.append(f"{name} lacks {', '.join(lacking)}")
    if bad:
        return _result("W7", ItemState.FAILED, "; ".join(bad), obs)
    return _result("W7", ItemState.PASSED, "session cookies carry Secure, HttpOnly and SameSite", obs)


# (path, what proves the real file or page answered). A 200 alone is not proof: many apps answer every path with their
# home page, so only the signature counts. Written from scratch.
EXPOSED: tuple[tuple[str, re.Pattern[bytes]], ...] = (
    ("/.env", re.compile(rb"(?m)^[A-Z][A-Z0-9_]{2,}=")),
    ("/.git/HEAD", re.compile(rb"^(ref: refs/|[0-9a-f]{40}\s*$)")),
    ("/.git/config", re.compile(rb"\[core\]")),
    ("/actuator/env", re.compile(rb"\"propertySources\"")),
    ("/debug/pprof/", re.compile(rb"goroutine")),
    ("/phpinfo.php", re.compile(rb"PHP Version")),
    ("/server-status", re.compile(rb"Apache Server Status")),
    ("/_profiler/", re.compile(rb"Symfony Profiler")),
    ("/__debug__/", re.compile(rb"djdt")),
    ("/console", re.compile(rb"Werkzeug")),
)


def _w8(origin: str, get: Fetch) -> ItemResult:
    found, obs, answered = [], [], 0
    for path, sig in EXPOSED:
        r = get(origin + path)
        if r.status is not None:
            answered += 1
        hit = r.status == 200 and bool(sig.search(r.body))
        obs.append(f"{path}: {r.status if r.status is not None else 'no answer'}{' (its contents)' if hit else ''}")
        if hit:
            found.append(path)
    if not answered:
        return _result("W8", ItemState.NOT_CHECKED, "the site did not answer", [])
    if found:
        return _result("W8", ItemState.FAILED, "served publicly: " + ", ".join(found), obs)
    return _result("W8", ItemState.PASSED, "none of the known files or debug paths is served", obs)


class _Scripts(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.src: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag == "script":
            src = dict(attrs).get("src")
            if src:
                self.src.append(src)


def _w9(origin: str, home: Response, get: Fetch) -> ItemResult:
    parser = _Scripts()
    try:
        parser.feed(home.body.decode("utf-8", "replace"))
    except Exception:  # noqa: BLE001 (any malformed page: there are just no scripts to follow)
        pass
    same = []
    for src in parser.src:
        full = urllib.parse.urljoin(origin + "/", src)
        if origin_of_safe(full) == origin and urllib.parse.urlsplit(full).path.endswith(".js"):
            same.append(full.split("#")[0].split("?")[0])
    if not same:
        return _result("W9", ItemState.NOT_CHECKED, "the home page loads no script from this origin", [])
    found, obs = [], []
    for js in same[:3]:
        r = get(js + ".map")
        hit = r.status == 200 and b'"mappings"' in r.body
        obs.append(f"{urllib.parse.urlsplit(js).path}.map: {r.status if r.status is not None else 'no answer'}")
        if hit:
            found.append(urllib.parse.urlsplit(js).path + ".map")
    if found:
        return _result("W9", ItemState.FAILED, "source maps are served: " + ", ".join(found), obs)
    return _result("W9", ItemState.PASSED, "no source map is served for the home page's scripts", obs)


def origin_of_safe(url: str) -> str | None:
    try:
        return origin_of(url)
    except ValueError:
        return None


STACK_TRACES: tuple[tuple[str, re.Pattern[bytes]], ...] = (
    ("Python traceback", re.compile(rb"Traceback \(most recent call last\)")),
    ("Werkzeug debugger", re.compile(rb"Werkzeug Debugger")),
    ("Django debug page", re.compile(rb"You're seeing this error because you have <code>DEBUG = True")),
    ("Node stack", re.compile(rb"\n\s+at [\w.<>]+ \(.*:\d+:\d+\)")),
    ("Java stack", re.compile(rb"\n\s+at [\w.$]+\([\w]+\.java:\d+\)")),
    ("PHP error", re.compile(rb"(Fatal error|Stack trace):.*on line \d+", re.S)),
    ("Rails error page", re.compile(rb"Action Controller: Exception caught")),
)


def _w10(origin: str, get: Fetch) -> ItemResult:
    r = get(f"{origin}/vibesecure-missing-{secrets.token_hex(6)}")  # a path that cannot exist: the only probe used
    if r.status is None:
        return _result("W10", ItemState.NOT_CHECKED, "the site did not answer", [])
    hits = [name for name, sig in STACK_TRACES if sig.search(r.body)]
    obs = [f"a missing path answered {r.status}"]
    if hits:
        return _result("W10", ItemState.FAILED, "the error page shows a stack trace: " + ", ".join(hits), obs)
    return _result("W10", ItemState.PASSED, "the error page shows no stack trace", obs)


def _home(origin: str, get: Fetch) -> Response:
    """The home page, following at most three redirects that stay on this origin (to /login, say); W4 asks plain HTTP
    on its own, so nothing off the origin is ever followed."""
    r = get(origin + "/")
    for _ in range(3):
        to = r.header("Location") if r.status in (301, 302, 303, 307, 308) else None
        nxt = urllib.parse.urljoin(origin + "/", to) if to else None
        if not nxt or origin_of_safe(nxt) != origin:
            break
        r = get(nxt)
    return r


def probe(url: str, get: Fetch = fetch) -> list[ItemResult]:
    """Run every URL check against the origin of `url`. `get` replaces the sender, for tests only."""
    origin = origin_of(url)
    home = _home(origin, get)
    if home.status is None:  # no answer at all: nothing else is asked (W4 still tells a refused certificate apart)
        rest = [_result(i, ItemState.NOT_CHECKED, "the site did not answer", []) for i in ("W5", "W6", "W7", "W8", "W9", "W10")]
        return [_w4(origin, home, get), *rest]
    return [
        _w4(origin, home, get), _w5(origin, home), _w6(origin, get), _w7(origin, [home]), _w8(origin, get),
        _w9(origin, home, get), _w10(origin, get),
    ]  # fmt: skip
