"""vibesecure's local app front door: a read-only web server on this machine for the reports of finished scans.

Python standard library only. It listens on 127.0.0.1 and nothing else, wants a random token (given in the address it
opens, then kept in a cookie), and refuses a request whose Host header is not this machine's (a web page on another
site cannot reach it through DNS tricks). It serves a fixed list of files from the scan folders recorded in `runs.json`;
the browser names a run by its id and a file by a fixed key, never by a path. It runs no scan; the one thing it writes is `settings.json` (caps and chat route), by a stricter route than reading.
No logic lives here: it hands out what the scan already wrote.
"""

import json
import os
import secrets
import sys
import webbrowser
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

from vibesecure.cache.content_hash_cache import default_cache_dir
from vibesecure.cli import runs
from vibesecure.cli.settings import DEFAULTS, load_settings, save_settings
from vibesecure.model.budget import MAX_CAP_USD
from vibesecure.report.html import HTML_FILE
from vibesecure.report.json_report import REPORT_FILE, SUMMARY_FILE

# the key the browser asks for -> (file name in the scan folder, content type)
FILES = {
    "summary": (SUMMARY_FILE, "application/json"),
    "report": (REPORT_FILE, "application/json"),
    "view": ("security-view.json", "application/json"),
    "pending": ("pending.json", "application/json"),
    "graph": (HTML_FILE, "text/html; charset=utf-8"),
}
ASSETS = Path(__file__).parent / "app_assets"
# the page and its files, by exact request path -> (file in app_assets, content type)
STATIC = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/app.css": ("app.css", "text/css; charset=utf-8"),
    "/app.js": ("app.js", "text/javascript; charset=utf-8"),
    "/mark.svg": ("mark.svg", "image/svg+xml"),
}
# the app loads nothing from outside itself; the scan's own graph page is framed from here, sandboxed
APP_POLICY = "default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; frame-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"
COOKIE = "vibesecure_token"
HOSTS = {"127.0.0.1", "localhost"}
MAX_BODY = 4096  # settings are three small fields


class AppServer(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, port: int, token: str, cache_dir: Path | None = None) -> None:
        super().__init__(("127.0.0.1", port), _Handler)
        self.token = token
        self.cache_dir = cache_dir


class _Handler(BaseHTTPRequestHandler):
    server: AppServer

    def log_message(self, format: str, *args: Any) -> None:  # the default writes every request to stderr
        return

    def _send(self, status: HTTPStatus, body: bytes, content_type: str, extra: dict[str, str] | None = None) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _json(self, status: HTTPStatus, data: Any) -> None:
        self._send(status, json.dumps(data).encode("utf-8"), "application/json")

    def _host_ok(self) -> bool:
        host = (self.headers.get("Host") or "").rsplit(":", 1)[0].strip("[]")
        return host in HOSTS

    def _cookie_token(self) -> str:
        for part in (self.headers.get("Cookie") or "").split(";"):
            name, _, value = part.strip().partition("=")
            if name == COOKIE:
                return value
        return ""

    def do_GET(self) -> None:  # noqa: N802 (the name the base class calls)
        if not self._host_ok():
            self._json(HTTPStatus.FORBIDDEN, {"error": "unknown host"})
            return
        url = urlparse(self.path)
        given = parse_qs(url.query).get("t", [""])[0]
        cookie = {}
        if secrets.compare_digest(given.encode(), self.server.token.encode()):
            cookie = {"Set-Cookie": f"{COOKIE}={self.server.token}; HttpOnly; SameSite=Strict; Path=/"}
        elif not secrets.compare_digest(self._cookie_token().encode(), self.server.token.encode()):
            self._json(HTTPStatus.UNAUTHORIZED, {"error": "open the address vibesecure printed, it carries the access token"})
            return
        parts = [p for p in url.path.split("/") if p]
        if url.path in STATIC:
            name, content_type = STATIC[url.path]
            self._send(HTTPStatus.OK, (ASSETS / name).read_bytes(), content_type, {**cookie, "Content-Security-Policy": APP_POLICY})
        elif parts == ["api", "settings"]:
            self._send(HTTPStatus.OK, json.dumps(self._settings()).encode("utf-8"), "application/json", cookie)
        elif parts == ["api", "runs"]:
            self._send(HTTPStatus.OK, json.dumps(runs.list_runs(self.server.cache_dir)).encode("utf-8"), "application/json", cookie)
        elif len(parts) == 4 and parts[:2] == ["api", "runs"] and parts[3] in FILES:
            self._run_file(parts[2], parts[3], cookie)
        else:
            self._json(HTTPStatus.NOT_FOUND, {"error": "not found"})

    def _settings(self) -> dict[str, Any]:
        # whether a key exists is shown so the page can grey out the key route; its value never leaves the process
        return {**load_settings(self._cache_dir()), "key_available": bool(os.environ.get("OPENROUTER_API_KEY")), "max_cap_usd": MAX_CAP_USD}

    def _cache_dir(self) -> Path:
        return self.server.cache_dir or default_cache_dir()

    def do_PUT(self) -> None:  # noqa: N802 (the name the base class calls)
        """Save settings. Stricter than reading: the cookie only (not the address), JSON only, and the
        request must come from this app's own page, so another site cannot change a cap."""
        url = urlparse(self.path)
        if not self._host_ok():
            self._json(HTTPStatus.FORBIDDEN, {"error": "unknown host"})
        elif not secrets.compare_digest(self._cookie_token().encode(), self.server.token.encode()):
            self._json(HTTPStatus.UNAUTHORIZED, {"error": "not signed in"})
        elif url.path != "/api/settings":
            self._json(HTTPStatus.NOT_FOUND, {"error": "not found"})
        elif not (self.headers.get("Content-Type") or "").startswith("application/json") or self._foreign_origin():
            self._json(HTTPStatus.FORBIDDEN, {"error": "request refused"})
        else:
            try:
                length = int(self.headers.get("Content-Length") or 0)
                body = json.loads(self.rfile.read(length)) if 0 < length <= MAX_BODY else None
            except (ValueError, OSError):
                body = None
            if not isinstance(body, dict):
                self._json(HTTPStatus.BAD_REQUEST, {"error": "send a JSON object"})
                return
            save_settings(self._cache_dir(), {k: v for k, v in body.items() if k in DEFAULTS})
            self._send(HTTPStatus.OK, json.dumps(self._settings()).encode("utf-8"), "application/json")

    def _foreign_origin(self) -> bool:
        origin = self.headers.get("Origin")
        return origin is not None and origin != f"http://{self.headers.get('Host')}"

    def _run_file(self,rid: str, key: str, cookie: dict[str, str]) -> None:
        run = runs.find_run(rid, self.server.cache_dir)
        name, content_type = FILES[key]
        path = Path(str(run["path"])) / name if run else None
        if path is None or not path.is_file():
            self._json(HTTPStatus.NOT_FOUND, {"error": "that run or file does not exist"})
            return
        extra = {"Content-Security-Policy": "sandbox allow-scripts"} if key == "graph" else {}  # the scan's page runs without access to this app
        self._send(HTTPStatus.OK, path.read_bytes(), content_type, {**cookie, **extra})


def serve(port: int = 0, open_browser: bool = True, cache_dir: Path | None = None) -> int:
    """Serve until interrupted. Port 0 picks a free one."""
    token = secrets.token_urlsafe(24)
    try:
        server = AppServer(port, token, cache_dir)
    except OSError as exc:
        print(f"error: cannot listen on 127.0.0.1:{port}: {exc}", file=sys.stderr)
        return 2
    address = f"http://127.0.0.1:{server.server_address[1]}/?t={token}"
    print(f"vibesecure app: {address}\nPress Ctrl+C to stop. It listens on this machine only.", flush=True)
    if open_browser:
        webbrowser.open(address)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0
