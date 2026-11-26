"""vibesecure's local app front door: a read-only web server on this machine for the reports of finished scans.

Python standard library only. It listens on 127.0.0.1 and nothing else, wants a random token (given in the address it
opens, then kept in a cookie), and refuses a request whose Host header is not this machine's (a web page on another
site cannot reach it through DNS tricks). It serves a fixed list of files from the scan folders recorded in `runs.json`;
the browser names a run by its id and a file by a fixed key, never by a path. What it changes (settings,
memory, conversations, red team approvals) goes by a stricter route than reading: the cookie only, JSON only, this
page's own origin. It starts a live red team session (attack/live.py, decided 2026-11-16) and, by the same strict route, a scan or an
Evaluate job (cli/jobs.py: our own CLI as a child process, 2026-11-17); both live in this process and stop when it closes.
No logic lives here: it hands out what the scan already wrote, and the engine's modules do the rest.
"""

import json
import os
import secrets
import sys
import threading
import webbrowser
from time import perf_counter
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

from vibesecure.attack import live
from vibesecure.attack import store as attack_store
from vibesecure.attack.approve import write_decision
from vibesecure.attack.ledger import Ledger
from vibesecure.cache import snapshot
from vibesecure.cache.content_hash_cache import default_cache_dir
from vibesecure.cli import agent_runner, chats, jobs, map_ask, memory, runs
from vibesecure.cli.settings import DEFAULTS, load_settings, save_settings
from vibesecure.report.fix_prompt import fix_prompt
from vibesecure.report.html import HTML_FILE, PAGE_MARK, PAGE_MARK_NAME
from vibesecure.report.json_report import REPORT_FILE, SUMMARY_FILE

# the key the browser asks for -> (file name in the scan folder, content type)
FRESHNESS = ("freshness", "changes")  # is a run current, and what changed since (cache/snapshot.py)
FILES = {
    "summary": (SUMMARY_FILE, "application/json"),
    "report": (REPORT_FILE, "application/json"),
    "map": ("map.json", "application/json"),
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
    # the same face the map page embeds (SIL OFL), so the frame and the map read as one app on any device
    "/inter.woff2": ("../../report/assets/floorplan/vendor/fonts/inter-latin-wght-normal.woff2", "font/woff2"),
}
# the app loads nothing from outside itself; the scan's own graph page is framed from here, sandboxed
APP_POLICY = "default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; frame-src http://127.0.0.1:* http://localhost:*; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"
COOKIE = "vibesecure_token"
HOSTS = {"127.0.0.1", "localhost"}
MAX_BODY = 8192  # settings are three small fields; a question is at most 4,000 characters
MAX_ASK_BODY = 32768  # a question from the map page carries the cards it is about
ASK_HEADER = "x-floorplan-token"  # the header floorplan's page sends its token in


class AppServer(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, port: int, token: str, cache_dir: Path | None = None) -> None:
        super().__init__(("127.0.0.1", port), _Handler)
        self.token = token
        self.cache_dir = cache_dir
        self._lock = threading.Lock()
        self._streaming: set[str] = set()
        self.ask_runs: dict[str, str] = {}  # ask token -> the run whose map page holds it
        self.asking: dict[str, threading.Event] = {}  # run -> how to stop the question being answered
        self.conversations = map_ask.Conversations()
        self.live = live.Sessions()  # open red team sessions the operator steers from the window
        self.jobs = jobs.Jobs()  # scans and Evaluate work the person started from the window (our own CLI as a child)

    def start_ask(self, rid: str) -> threading.Event:
        """One question per map at a time: a new one stops the one before (the page does the same)."""
        stop = threading.Event()
        with self._lock:
            if rid in self.asking:
                self.asking[rid].set()
            self.asking[rid] = stop
        return stop

    def end_ask(self, rid: str, stop: threading.Event) -> None:
        with self._lock:
            if self.asking.get(rid) is stop:
                del self.asking[rid]

    def begin_stream(self, cid: str) -> bool:
        """One answer at a time per conversation, or a second tab would start the agent twice for the same question."""
        with self._lock:
            if cid in self._streaming:
                return False
            self._streaming.add(cid)
            return True

    def end_stream(self, cid: str) -> None:
        with self._lock:
            self._streaming.discard(cid)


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
        if url.path == "/api/flows":  # the map page reads the flows the person had built (saved in the scan's ask/ folder)
            self._flows("GET")
            return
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
        elif parts == ["api", "memory"]:
            self._send(HTTPStatus.OK, json.dumps({"items": memory.items(self.server.cache_dir), "pending": memory.pending(self.server.cache_dir)}).encode("utf-8"), "application/json", cookie)
        elif parts == ["api", "runs"]:
            here = str(Path.cwd().resolve()).lower()  # the project vibesecure was started in: its graph opens first
            listed = [{**r, "here": str(Path(str(r.get("target", ""))).resolve()).lower() == here} for r in runs.list_runs(self.server.cache_dir)]
            self._send(HTTPStatus.OK, json.dumps(listed).encode("utf-8"), "application/json", cookie)
        elif len(parts) == 4 and parts[:2] == ["api", "runs"] and parts[3] == "graph-link":
            self._graph_link(parts[2], cookie)
        elif len(parts) == 4 and parts[:2] == ["api", "runs"] and parts[3] == "fix-prompt":
            self._fix_prompt(parts[2], cookie)
        elif len(parts) == 4 and parts[:2] in (["api", "runs"], ["api", "attacks"]) and parts[3] in FRESHNESS:
            self._freshness(self._chat_dir(parts[1], parts[2]), parts[3], cookie)
        elif len(parts) == 4 and parts[:2] == ["api", "runs"] and parts[3] in FILES:
            self._run_file(parts[2], parts[3], cookie)
        elif len(parts) >= 4 and parts[:2] in (["api", "runs"], ["api", "attacks"]) and parts[3] == "chats":
            self._chats_get(parts)
        elif parts == ["api", "attacks"]:
            self._send(HTTPStatus.OK, json.dumps(attack_store.list_runs(self.server.cache_dir)).encode("utf-8"), "application/json", cookie)
        elif len(parts) == 3 and parts[:2] == ["api", "attacks"]:
            detail = attack_store.run_detail(self.server.cache_dir, parts[2])
            if detail is None:
                self._json(HTTPStatus.NOT_FOUND, {"error": "that red team run does not exist"})
            else:
                self._send(HTTPStatus.OK, json.dumps(detail).encode("utf-8"), "application/json", cookie)
        elif len(parts) == 4 and parts[:2] == ["api", "attacks"] and parts[3] == "graph":
            self._attack_graph(parts[2], cookie)
        elif len(parts) == 4 and parts[:2] == ["api", "attacks"] and parts[3] == "fix-prompt":
            self._attack_fix_prompt(parts[2], cookie)
        elif len(parts) == 4 and parts[:2] == ["api", "attacks"] and parts[3] == "live":
            self._live_get(parts[2], cookie)
        elif parts[:2] == ["api", "evaluate"]:
            self._evaluate_get(parts, cookie)
        elif parts[:2] == ["api", "ship"]:
            self._ship_get(parts, cookie)
        elif parts[:2] == ["api", "posture"]:
            self._posture_get(parts, cookie)
        elif parts == ["api", "jobs"]:
            self._send(HTTPStatus.OK, json.dumps(self.server.jobs.listing()).encode("utf-8"), "application/json", cookie)
        elif len(parts) == 3 and parts[:2] == ["api", "jobs"] and (job := self.server.jobs.get(parts[2])) is not None:
            self._send(HTTPStatus.OK, json.dumps(job.state()).encode("utf-8"), "application/json", cookie)
        else:
            self._json(HTTPStatus.NOT_FOUND, {"error": "not found"})

    def _evaluate_get(self, parts: list[str], cookie: dict[str, str]) -> None:
        """Evaluate, read-only: every scan's cases and runs (/api/evaluate), one scan's cases (/api/evaluate/<scan>/cases),
        one run's result (/api/evaluate/<scan>/runs/<run id>)."""
        from vibesecure.evaluate import store as ev_store  # imported here: Evaluate loads only when its tab is used

        if parts == ["api", "evaluate"]:
            self._send(HTTPStatus.OK, json.dumps(ev_store.overview(self.server.cache_dir)).encode("utf-8"), "application/json", cookie)
            return
        out = self._run_dir(parts[2]) if len(parts) >= 4 else None
        if out is None or not ev_store.has_cases(out):
            self._json(HTTPStatus.NOT_FOUND, {"error": "that scan has no Evaluate cases"})
        elif len(parts) == 4 and parts[3] == "cases":
            self._send(HTTPStatus.OK, json.dumps(ev_store.cases(out)).encode("utf-8"), "application/json", cookie)
        elif len(parts) == 5 and parts[3] == "runs" and (res := ev_store.run_result(out, parts[4])) is not None:
            self._send(HTTPStatus.OK, json.dumps(res).encode("utf-8"), "application/json", cookie)
        elif len(parts) == 6 and parts[3] == "runs" and parts[5] in FRESHNESS:
            self._freshness(ev_store.run_dir(out, parts[4]), parts[5], cookie)
        else:
            self._json(HTTPStatus.NOT_FOUND, {"error": "not found"})

    def _ship_get(self, parts: list[str], cookie: dict[str, str]) -> None:
        """Ship, read-only: every project's runs (/api/ship), one run with its verdict built now (/api/ship/<scan>/runs/<id>)."""
        from vibesecure.improve import ship  # imported here: Ship loads only when its tab is used

        if parts == ["api", "ship"]:
            self._send(HTTPStatus.OK, json.dumps(ship.overview(self.server.cache_dir)).encode("utf-8"), "application/json", cookie)
            return
        if len(parts) == 6 and parts[3] == "runs" and parts[5] in FRESHNESS and (out := self._run_dir(parts[2])) is not None:
            ok = parts[4] in ship.runs(out)  # an id from the list only: nothing else reaches the file system
            self._freshness(out / "ship" / ship.RUNS / parts[4] if ok else None, parts[5], cookie)
            return
        out = self._run_dir(parts[2]) if len(parts) == 5 and parts[3] == "runs" else None
        shown = ship.view(out, parts[4], self.server.cache_dir) if out is not None else None
        if shown is None:
            self._json(HTTPStatus.NOT_FOUND, {"error": "that Ship run does not exist"})
        else:
            self._send(HTTPStatus.OK, json.dumps(shown).encode("utf-8"), "application/json", cookie)

    def _posture_get(self, parts: list[str], cookie: dict[str, str]) -> None:
        """Posture, read-only: every project's runs (/api/posture), one saved run (/api/posture/<scan>/runs/<id>)."""
        from vibesecure.improve import export, posture  # imported here: Posture loads only when its screen is used

        if parts == ["api", "posture"]:
            self._send(HTTPStatus.OK, json.dumps(posture.overview(self.server.cache_dir)).encode("utf-8"), "application/json", cookie)
            return
        if len(parts) == 6 and parts[3] == "runs" and parts[5] in FRESHNESS and (out := self._run_dir(parts[2])) is not None:
            ok = parts[4] in posture.runs(out)  # an id from the list only: nothing else reaches the file system
            self._freshness(out / posture.FOLDER / posture.RUNS / parts[4] if ok else None, parts[5], cookie)
            return
        if len(parts) == 6 and parts[3] == "runs" and parts[5] == posture.CYCLONEDX and (out := self._run_dir(parts[2])) is not None:
            # the AI-BOM file, as a download; the run id comes from the list only
            path = out / posture.FOLDER / posture.RUNS / parts[4] / posture.CYCLONEDX if parts[4] in posture.runs(out) else None
            if path is None or not path.is_file():
                self._json(HTTPStatus.NOT_FOUND, {"error": "that run has no AI-BOM"})
                return
            self._send(HTTPStatus.OK, path.read_bytes(), "application/vnd.cyclonedx+json",
                       {**cookie, "Content-Disposition": f'attachment; filename="aibom-{parts[4]}.cdx.json"'})  # fmt: skip
            return
        if len(parts) == 6 and parts[3] == "runs" and parts[5].removesuffix(".md") in export.DOCS and parts[5].endswith(".md"):
            # a Markdown document built now by code from the saved run; the run id comes from the list only
            out = self._run_dir(parts[2])
            shown = posture.view(out, parts[4]) if out is not None and parts[4] in posture.runs(out) else None
            if shown is None:
                self._json(HTTPStatus.NOT_FOUND, {"error": "that Posture run does not exist"})
                return
            doc = parts[5].removesuffix(".md")
            self._send(HTTPStatus.OK, export.markdown(shown, doc).encode("utf-8"), "text/markdown; charset=utf-8",
                       {**cookie, "Content-Disposition": f'attachment; filename="{doc}-{parts[4]}.md"'})  # fmt: skip
            return
        out = self._run_dir(parts[2]) if len(parts) == 5 and parts[3] == "runs" else None
        shown = posture.view(out, parts[4]) if out is not None and parts[4] in posture.runs(out) else None
        if shown is None:
            self._json(HTTPStatus.NOT_FOUND, {"error": "that Posture run does not exist"})
        else:
            self._send(HTTPStatus.OK, json.dumps(shown).encode("utf-8"), "application/json", cookie)

    def _ship_post(self, parts: list[str]) -> None:
        """The person's two writes on a Ship run, both strict (cookie only, this page's origin, JSON): dismiss a blocking
        agent concern with a reason (/api/ship/<scan>/runs/<id>/dismiss), mark a key from git history rotated (/rotated)."""
        from vibesecure.improve import ship

        if (body := self._write_body()) is None:
            return
        out = self._run_dir(parts[2])
        if out is None:
            self._json(HTTPStatus.NOT_FOUND, {"error": "that scan does not exist"})
            return
        try:
            if parts[5] == "dismiss":
                shown = ship.dismiss(out, parts[4], str(body.get("concern") or ""), str(body.get("reason") or ""))
            else:
                shown = ship.mark_rotated(out, parts[4], str(body.get("finding") or ""))
        except ValueError as exc:
            self._json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
            return
        self._json(HTTPStatus.OK, shown)

    def _freshness(self, folder: Path | None, what: str, cookie: dict[str, str]) -> None:
        """Whether a run is current (`freshness`: the hashes decide) and what changed since (`changes`: the diff against
        the recorded commit, which only explains). Read-only; the paths diffed come from the hashes, never the request."""
        if folder is None:
            self._json(HTTPStatus.NOT_FOUND, {"error": "that run does not exist"})
            return
        snap = snapshot.load(folder)
        body: object = snapshot.status(snap) if what == "freshness" else {"files": snapshot.diff(snap) if snap else []}
        self._send(HTTPStatus.OK, json.dumps(body).encode("utf-8"), "application/json", cookie)

    def _evaluate_confirm(self, scan: str) -> None:
        """The person confirms one feature's endpoint from the app: a strict write (cookie only, this page's origin, JSON)."""
        from vibesecure.evaluate import run as ev_run
        from vibesecure.evaluate import store as ev_store

        if (body := self._write_body()) is None:
            return
        out = self._run_dir(scan)
        feature = body.get("feature")
        if out is None or not ev_store.has_cases(out) or not isinstance(feature, str):
            self._json(HTTPStatus.NOT_FOUND, {"error": "that scan or feature does not exist"})
            return
        try:
            ep = ev_run.confirm(out, feature)
        except KeyError:
            self._json(HTTPStatus.NOT_FOUND, {"error": "that feature has no endpoint"})
            return
        self._json(HTTPStatus.OK, {"feature": ep.feature, "confirmed": ep.confirmed})

    def _settings(self) -> dict[str, Any]:
        return {**load_settings(self._cache_dir()), "launch_available": agent_runner.available("claude-code")}

    def _cache_dir(self) -> Path:
        return self.server.cache_dir or default_cache_dir()

    def _write_body(self) -> dict[str, Any] | None:
        """The JSON body of a request that changes something, or None after an error has been sent. Stricter than
        reading: the cookie only (not the address), JSON only, and the request must come from this app's own page,
        so another site cannot change a cap or put words in a conversation."""
        if not self._host_ok():
            self._json(HTTPStatus.FORBIDDEN, {"error": "unknown host"})
        elif not secrets.compare_digest(self._cookie_token().encode(), self.server.token.encode()):
            self._json(HTTPStatus.UNAUTHORIZED, {"error": "not signed in"})
        elif not (self.headers.get("Content-Type") or "").startswith("application/json") or self._foreign_origin():
            self._json(HTTPStatus.FORBIDDEN, {"error": "request refused"})
        else:
            try:
                length = int(self.headers.get("Content-Length") or 0)
                body = json.loads(self.rfile.read(length)) if 0 < length <= MAX_BODY else None
            except (ValueError, OSError):
                body = None
            if isinstance(body, dict):
                return body
            self._json(HTTPStatus.BAD_REQUEST, {"error": "send a JSON object"})
        return None

    def do_PUT(self) -> None:  # noqa: N802 (the name the base class calls)
        if urlparse(self.path).path != "/api/settings":
            self._json(HTTPStatus.NOT_FOUND, {"error": "not found"})
        elif (body := self._write_body()) is not None:
            save_settings(self._cache_dir(), {k: v for k, v in body.items() if k in DEFAULTS})
            self._send(HTTPStatus.OK, json.dumps(self._settings()).encode("utf-8"), "application/json")

    def _run_dir(self, rid: str) -> Path | None:
        run = runs.find_run(rid, self.server.cache_dir)
        return Path(str(run["path"])) if run else None

    def _chat_dir(self, kind: str, rid: str) -> Path | None:
        """The folder a conversation belongs to: a scan's (`runs`) or a red team run's (`attacks`). Conversations are keyed
        by that folder, so a scan and a red team run never share one."""
        return attack_store.find_dir(self.server.cache_dir, rid) if kind == "attacks" else self._run_dir(rid)

    def do_POST(self) -> None:  # noqa: N802 (the name the base class calls)
        """Ask a question (a new conversation, or the next question in one), or withdraw the open one."""
        parts = [p for p in urlparse(self.path).path.split("/") if p]
        if parts[:2] == ["api", "memory"]:
            self._memory_write("POST", parts[2:])
            return
        if parts == ["api", "ask"]:
            self._ask()
            return
        if parts == ["api", "flows"]:
            self._flows("POST")
            return
        if len(parts) == 4 and parts[:2] == ["api", "attacks"] and parts[3] in ("approve", "reject"):
            self._attack_decide(parts[2], parts[3] == "approve")
            return
        if len(parts) == 4 and parts[:2] == ["api", "evaluate"] and parts[3] == "confirm":
            self._evaluate_confirm(parts[2])
            return
        if len(parts) == 6 and parts[:2] == ["api", "ship"] and parts[3] == "runs" and parts[5] in ("dismiss", "rotated"):
            self._ship_post(parts)
            return
        if parts == ["api", "jobs"] or (len(parts) == 4 and parts[:2] == ["api", "jobs"] and parts[3] == "stop"):
            self._jobs_post(parts)
            return
        if parts == ["api", "attacks", "live"] or (len(parts) == 5 and parts[:2] == ["api", "attacks"] and parts[3] == "live"):
            self._live_post(parts)
            return
        if parts == ["api", "cancel"]:
            if (rid := self._ask_run()) is not None:
                with self.server._lock:
                    stop = self.server.asking.get(rid)
                if stop is not None:
                    stop.set()
                self._json(HTTPStatus.OK, {"ok": True})
            return
        if not (len(parts) in (4, 6) and parts[:2] in (["api", "runs"], ["api", "attacks"]) and parts[3] == "chats"):
            self._json(HTTPStatus.NOT_FOUND, {"error": "not found"})
            return
        if (body := self._write_body()) is None:
            return
        attack = parts[1] == "attacks"
        out_dir = self._chat_dir(parts[1], parts[2])
        if out_dir is None:
            self._json(HTTPStatus.NOT_FOUND, {"error": "that run does not exist"})
            return
        try:
            if len(parts) == 6 and parts[5] == "cancel":
                self._json(HTTPStatus.OK, chats.cancel(out_dir, parts[4], self.server.cache_dir))
            elif len(parts) == 4:
                # the page may pick the route for one question; Settings holds the default. A red team question is always
                # answered by Claude Code started here (on Sonnet 4.6): the agent route's front door serves scans only.
                asked = body.get("route")
                route = "launch" if attack else asked if asked in chats.ROUTES else str(load_settings(self._cache_dir())["chat_route"])
                if route == "launch" and not agent_runner.available("claude-code"):
                    self._json(HTTPStatus.CONFLICT, {"error": "no_agent"})
                    return
                cid = body.get("conversation_id")
                tab = "attack" if attack else "scan"
                self._json(HTTPStatus.OK, chats.ask(out_dir, body.get("text"), route, tab=tab, cid=cid if isinstance(cid, str) else None, cache_dir=self.server.cache_dir))
            else:
                self._json(HTTPStatus.NOT_FOUND, {"error": "not found"})
        except chats.ChatError as exc:
            self._json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})

    def do_DELETE(self) -> None:  # noqa: N802 (the name the base class calls)
        parts = [p for p in urlparse(self.path).path.split("/") if p]
        if len(parts) == 3 and parts[:2] == ["api", "memory"]:
            self._memory_write("DELETE", parts[2:])
        elif parts == ["api", "flows"]:
            self._flows("DELETE")
        else:
            self._json(HTTPStatus.NOT_FOUND, {"error": "not found"})

    def _attack_decide(self, rid: str, approve: bool) -> None:
        """Approve or reject a pending red team action from the window: write the decision the serve process is waiting on.
        A strict write (cookie only, this page's own origin), like settings and memory."""
        if (body := self._write_body()) is None:
            return
        step_id = body.get("step_id")
        d = attack_store.find_dir(self.server.cache_dir, rid)
        if d is None or not isinstance(step_id, str) or not step_id:
            self._json(HTTPStatus.NOT_FOUND, {"error": "that run or step does not exist"})
            return
        write_decision(d, step_id, approve)
        self._json(HTTPStatus.OK, {"ok": True})

    def _live_get(self, rid: str, cookie: dict[str, str]) -> None:
        """A red team session's chat: the transcript, the reply streaming in, and whether it is still open."""
        session = self.server.live.get(rid)
        if session is not None:
            state = session.state()
        elif (d := attack_store.find_dir(self.server.cache_dir, rid)) is not None:
            state = {"running": False, "busy": False, "partial": "", "cost_usd": None, "transcript": live.read_transcript(d)}
        else:
            self._json(HTTPStatus.NOT_FOUND, {"error": "that red team run does not exist"})
            return
        self._send(HTTPStatus.OK, json.dumps(state).encode("utf-8"), "application/json", cookie)

    def _live_post(self, parts: list[str]) -> None:
        """Start a red team session (POST /api/attacks/live), send it a message (/<id>/live/send), or end it
        (/<id>/live/stop, or /finish to let it close cleanly). A strict write, like settings: this page's own origin only."""
        if (body := self._write_body()) is None:
            return
        try:
            if len(parts) == 3:
                if not agent_runner.available("claude-code"):
                    self._json(HTTPStatus.CONFLICT, {"error": "no_agent"})
                    return
                workdir, map_dir, scan_dir = Path.cwd(), None, None
                project = body.get("project")
                if isinstance(project, str) and project:
                    run = runs.find_run(project, self.server.cache_dir)
                    if run is None:
                        raise live.LiveError("that scanned project is not in the list")
                    workdir = Path(str(run.get("target") or Path.cwd()))  # scripts (starting the app) run in the project
                    map_dir = Path(str(run["path"])) if (Path(str(run["path"])) / "graph.json").is_file() else None
                    scan_dir = Path(str(run["path"]))
                session = self.server.live.start(
                    self.server.cache_dir, target_url=body.get("url"), mode=body.get("mode", "manual"), request=body.get("text"),
                    workdir=workdir, map_dir=map_dir, scan_dir=scan_dir,
                )  # fmt: skip
                self._json(HTTPStatus.OK, {"id": Ledger.load(session.out_dir).run.id})
                return
            open_session = self.server.live.get(parts[2])
            if open_session is None:
                raise live.LiveError("this red team session is not open in this window")
            if parts[4] == "send":
                open_session.send(body.get("text"))
            elif parts[4] == "stop":
                open_session.stop()
            elif parts[4] == "finish":
                open_session.finish()
            else:
                self._json(HTTPStatus.NOT_FOUND, {"error": "not found"})
                return
            self._json(HTTPStatus.OK, open_session.state())
        except live.LiveError as exc:
            self._json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})

    def _jobs_post(self, parts: list[str]) -> None:
        """Start a scan or an Evaluate job (POST /api/jobs), or stop one (/api/jobs/<id>/stop). A strict write. The job is
        our own CLI with the arguments built here from checked values: a folder that exists, a scan from the list, a URL."""
        if (body := self._write_body()) is None:
            return
        if len(parts) == 4:
            job = self.server.jobs.get(parts[2])
            if job is None:
                self._json(HTTPStatus.NOT_FOUND, {"error": "that job is not open in this window"})
                return
            job.stop()
            self._json(HTTPStatus.OK, {k: v for k, v in job.state().items() if k != "lines"})
            return
        kind = body.get("kind")
        try:
            if kind == "scan":
                argv, label = jobs.scan_argv(self.server.cache_dir, body.get("path"))
                scan = runs.run_id(Path(argv[3]))
            elif kind in ("evaluate-generate", "evaluate-run"):
                scan = str(body.get("scan") or "")
                run = runs.find_run(scan, self.server.cache_dir)
                if run is None:
                    raise jobs.JobError("that scanned project is not in the list")
                out = str(run["path"])
                if not (Path(out) / ".cache" / "scan.json").is_file():
                    raise jobs.JobError("that scan has no map scan: scan the project again")
                if not agent_runner.available("claude-code"):
                    self._json(HTTPStatus.CONFLICT, {"error": "no_agent"})
                    return
                label = str(run.get("repo") or scan)
                if kind == "evaluate-generate":
                    argv = ["evaluate", "generate", out]
                else:
                    if not (Path(out) / "evaluate" / "cases.json").is_file():
                        raise jobs.JobError("write the test cases first")
                    argv = ["evaluate", "run", out, "--target", jobs.target_url(body.get("target"))]
            elif kind == "ship":
                scan = str(body.get("scan") or "")
                run = runs.find_run(scan, self.server.cache_dir)
                if run is None:
                    raise jobs.JobError("that scanned project is not in the list")
                out = str(run["path"])
                if not (Path(out) / "l0.json").is_file() or not (Path(out) / ".cache" / "scan.json").is_file():
                    raise jobs.JobError("that scan is not finished: scan the project again")
                label = str(run.get("repo") or scan)
                argv = ["ship", out]
                secret: dict[str, str] = {}
                if (url := str(body.get("url") or "").strip()):
                    argv += ["--url", jobs.target_url(url)]
                if (sb := str(body.get("supabase_url") or "").strip()):
                    key = str(body.get("supabase_key") or "").strip()
                    if not key:
                        raise jobs.JobError("give the Supabase anon key with its URL")
                    argv += ["--supabase-url", jobs.target_url(sb)]
                    secret = {"VIBESECURE_SUPABASE_ANON_KEY": key}  # in the child's environment only, never its arguments
                job = self.server.jobs.start("ship", argv, label, scan, secret_env=secret)
                self._json(HTTPStatus.OK, {k: v for k, v in job.state().items() if k != "lines"})
                return
            elif kind == "posture":
                from vibesecure.improve import posture

                scan = str(body.get("scan") or "")
                run = runs.find_run(scan, self.server.cache_dir)
                if run is None:
                    raise jobs.JobError("that scanned project is not in the list")
                out = str(run["path"])
                if (why := posture.can_start(Path(out), self.server.cache_dir)) is not None:
                    raise jobs.JobError(why)
                label, argv = str(run.get("repo") or scan), ["posture", out]
            else:
                raise jobs.JobError("unknown job")
            job = self.server.jobs.start(str(kind), argv, label, scan)
        except jobs.JobError as exc:
            self._json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
            return
        self._json(HTTPStatus.OK, {k: v for k, v in job.state().items() if k != "lines"})

    def _memory_write(self, method: str, rest: list[str]) -> None:
        """Notes the person keeps: add one, approve or reject a suggestion, delete a note. Only the page does this."""
        if (body := self._write_body()) is None:
            return
        cache = self.server.cache_dir
        try:
            if method == "POST" and rest == []:
                memory.add(body.get("text"), cache)
            elif method == "POST" and len(rest) == 3 and rest[0] == "proposals" and rest[1].isdigit() and rest[2] in ("approve", "reject"):
                memory.decide(int(rest[1]), rest[2] == "approve", body.get("text"), cache)
            elif method == "DELETE" and len(rest) == 1 and rest[0].isdigit():
                memory.delete(int(rest[0]), cache)
            else:
                self._json(HTTPStatus.NOT_FOUND, {"error": "not found"})
                return
        except chats.ChatError as exc:
            self._json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
            return
        self._json(HTTPStatus.OK, {"items": memory.items(cache), "pending": memory.pending(cache)})

    def _chats_get(self, parts: list[str]) -> None:
        """/api/runs/<id>/chats, /chats/<cid>, and /chats/<cid>/stream (the key route's answer, as server-sent events);
        the same under /api/attacks/<id> for a red team run's conversations."""
        out_dir = self._chat_dir(parts[1], parts[2])
        try:
            if out_dir is None:
                raise chats.ChatError("that run does not exist")
            if len(parts) == 4:
                self._json(HTTPStatus.OK, chats.list_chats(out_dir, self.server.cache_dir))
            elif len(parts) == 5:
                self._json(HTTPStatus.OK, chats.get(out_dir, parts[4], self.server.cache_dir))
            elif len(parts) == 6 and parts[5] == "stream":
                self._stream(out_dir, parts[4], attack=parts[1] == "attacks")
            else:
                self._json(HTTPStatus.NOT_FOUND, {"error": "not found"})
        except chats.ChatError as exc:
            self._json(HTTPStatus.NOT_FOUND, {"error": str(exc)})

    def _event(self, data: dict[str, str]) -> None:
        self.wfile.write(b"data: " + json.dumps(data).encode("utf-8") + b"\n\n")
        self.wfile.flush()

    def _stream(self, out_dir: Path, cid: str, attack: bool = False) -> None:
        chat = chats.get(out_dir, cid, self.server.cache_dir)
        waiting, route = chats.next_waiting(chat), chat.get("route")
        if waiting is None or route != "launch" or not self.server.begin_stream(cid):
            self._json(HTTPStatus.CONFLICT, {"error": "nothing to stream"})
            return
        try:
            self._stream_launch(out_dir, cid, chat, waiting, attack)
        finally:
            self.server.end_stream(cid)

    def _sse_headers(self) -> None:
        self.send_response(HTTPStatus.OK)
        for k, v in {"Content-Type": "text/event-stream", "Cache-Control": "no-store", "X-Accel-Buffering": "no", "X-Content-Type-Options": "nosniff"}.items():
            self.send_header(k, v)
        self.end_headers()

    def _stream_launch(self, out_dir: Path, cid: str, chat: dict[str, Any], waiting: dict[str, Any], attack: bool = False) -> None:
        """The launch route: the person's own coding agent is started, read-only, inside the scan (or red team run) folder,
        and its answer is streamed. The agent's own plan pays, so the call is traced with the cost the agent reports."""
        from vibesecure.cli import agent_runner, chat_model

        self._sse_headers()
        notes = memory.notes_text(self.server.cache_dir)
        model: str | None = None
        if attack:
            from vibesecure.attack import chat as attack_chat
            from vibesecure.attack.ledger import Ledger

            prompt = attack_chat.prompt(Ledger.load(out_dir).run, str(waiting["text"]), chat["messages"][:-1], notes)
            model = attack_chat.MODEL
        else:
            summary = chats.latest_summary(out_dir, cid, self.server.cache_dir)
            covered = summary["upto_message_id"] if summary else 0
            earlier = [m for m in chat["messages"][:-1] if m["id"] > covered]
            user = chat_model.build_user(out_dir, str(waiting["text"]), earlier, summary["text"] if summary else "", notes)
            prompt = chat_model.AGENT_PREFIX + "\n\n" + user
        started, began = chats.now(), perf_counter()
        trace: dict[str, Any] = {"model": model or "claude-code", "prompt": prompt, "message_id": waiting["id"]}
        outcome, text = "interrupted", ""
        events = agent_runner.run("claude-code", prompt, out_dir, model=model)
        try:
            for event in events:
                if "final" in event:
                    text = str(event["final"]) or "(no answer)"
                    done = chats.reply(out_dir, cid, text, "claude-code", self.server.cache_dir)
                    trace.update(message_id=done["messages"][-1]["id"], cost_usd=event.get("cost_usd"), input_tokens=event.get("input_tokens"), output_tokens=event.get("output_tokens"))
                    outcome = "answered"
                    self._event({"done": text})
                elif "error" in event:
                    outcome, text = "failed", str(event["error"])
                    self._event({"error": text})
                else:
                    self._event(event)
        except (BrokenPipeError, ConnectionError):
            pass  # the page went away; the question stays open
        finally:
            events.close()  # stops the agent if the page left before it finished
            chats.record_call(out_dir, cid, "answer", "launch", started, outcome, self.server.cache_dir, response=text or None, seconds=perf_counter() - began, **trace)

    def _foreign_origin(self) -> bool:
        origin = self.headers.get("Origin")
        return origin is not None and origin != f"http://{self.headers.get('Host')}"

    def _run_file(self, rid: str, key: str, cookie: dict[str, str]) -> None:
        run = runs.find_run(rid, self.server.cache_dir)
        name, content_type = FILES[key]
        path = Path(str(run["path"])) / name if run else None
        if path is None or not path.is_file():
            self._json(HTTPStatus.NOT_FOUND, {"error": "that run or file does not exist"})
            return
        body = path.read_bytes()
        if key == "graph":
            # served here, the map page may call this server (and nothing else) to ask the person's agent a question
            token = map_ask.ask_token(self.server.token, rid)
            self.server.ask_runs[token] = rid
            body = map_ask.page_for_app(body, token, agent_runner.available("claude-code"))
        self._send(HTTPStatus.OK, body, content_type, cookie)  # the page carries its own policy: no outside script

    def _attack_graph(self, rid: str, cookie: dict[str, str]) -> None:
        """The attack-path page for a red team run, built fresh from its ledger so it is live while the run proceeds. The
        page carries its own Content-Security-Policy (no network); it is framed sandboxed, like the scan's map page."""
        from vibesecure.attack.graph import page as attack_page
        from vibesecure.attack.ledger import Ledger

        d = attack_store.find_dir(self.server.cache_dir, rid)
        try:
            run = Ledger.load(d).run if d is not None else None
        except (OSError, ValueError):
            run = None
        if run is None:
            self._json(HTTPStatus.NOT_FOUND, {"error": "that red team run does not exist"})
            return
        self._send(HTTPStatus.OK, attack_page(run, d).encode("utf-8"), "text/html; charset=utf-8", cookie)

    def _attack_fix_prompt(self, rid: str, cookie: dict[str, str]) -> None:
        """The text the person copies into their own coding agent to fix what a red team run proved, built by code."""
        from vibesecure.attack.fix_prompt import attack_fix_prompt
        from vibesecure.attack.ledger import Ledger

        d = attack_store.find_dir(self.server.cache_dir, rid)
        try:
            run = Ledger.load(d).run if d is not None else None
        except (OSError, ValueError):
            run = None
        if run is None:
            self._json(HTTPStatus.NOT_FOUND, {"error": "that red team run does not exist"})
            return
        self._send(HTTPStatus.OK, json.dumps(attack_fix_prompt(run)).encode("utf-8"), "application/json", cookie)

    def _fix_prompt(self, rid: str, cookie: dict[str, str]) -> None:
        """The text the person copies into their own coding agent to fix the findings, built by code from the report."""
        run = runs.find_run(rid, self.server.cache_dir)
        try:
            report = json.loads((Path(str(run["path"])) / REPORT_FILE).read_text(encoding="utf-8")) if run else None
        except (OSError, ValueError):
            report = None
        if not isinstance(report, dict):
            self._json(HTTPStatus.NOT_FOUND, {"error": "that run or file does not exist"})
            return
        self._send(HTTPStatus.OK, json.dumps(fix_prompt(report)).encode("utf-8"), "application/json", cookie)

    def _ask_run(self) -> str | None:
        """The run a request from a map page is about, by the ask token in its header, or None after an error has been
        sent. The page is framed from the other loopback name, where the app's cookie is not sent, so the header is the proof."""
        given = self.headers.get(ASK_HEADER) or ""
        rid = next((r for t, r in list(self.server.ask_runs.items()) if secrets.compare_digest(given.encode(), t.encode())), None)
        if not self._host_ok():
            self._json(HTTPStatus.FORBIDDEN, {"error": "unknown host"})
        elif rid is None:
            self._json(HTTPStatus.UNAUTHORIZED, {"error": "reload the map"})
        elif self._foreign_origin():
            self._json(HTTPStatus.FORBIDDEN, {"error": "request refused"})
        else:
            return rid
        return None

    def _ask(self) -> None:
        """A question from the map page, answered by the person's agent as server-sent events, the way floorplan's page reads them."""
        if (rid := self._ask_run()) is None:
            return
        try:
            length = int(self.headers.get("Content-Length") or 0)
            body = json.loads(self.rfile.read(length)) if 0 < length <= MAX_ASK_BODY else None
        except (ValueError, OSError):
            body = None
        question = body.get("question") if isinstance(body, dict) else None
        if not (self.headers.get("Content-Type") or "").startswith("application/json") or not isinstance(question, str) or not question.strip():
            self._json(HTTPStatus.BAD_REQUEST, {"error": "send a question"})
            return
        assert isinstance(body, dict)
        run = runs.find_run(rid, self.server.cache_dir)
        repo = Path(str(run.get("target") or "")) if run else None
        self._sse_headers()
        talk = self.server.conversations
        session = talk.session(body.get("session"))
        stop = self.server.start_ask(rid)
        events = None
        mode = body.get("mode", "ask")
        try:
            if mode not in map_ask.MODES:
                self._sse("failure", {"code": "cli_error", "message": "This map can answer questions and build flows, not change the plan."})
            elif run is None or repo is None or not repo.is_dir():
                self._sse("failure", {"code": "cli_error", "message": "The scanned folder is not on this machine any more."})
            elif not agent_runner.available("claude-code"):
                self._sse("failure", {"code": "cli_missing", "message": "Claude Code was not found."})
            else:
                events = map_ask.answer(Path(str(run["path"])), str(repo), question, talk.earlier(session) if mode == "ask" else [], stop=stop, mode=mode)
                for name, data in events:
                    if name == "answer" and mode == "ask":
                        talk.add(session, question, str(data.get("answer") or ""))
                        data = {**data, "session": session}
                    self._sse(name, data)
        except (BrokenPipeError, ConnectionError):
            pass  # the page went away
        finally:
            if events is not None:
                events.close()  # stops the agent if the page left before it finished
            self.server.end_ask(rid, stop)

    def _flows(self, method: str) -> None:
        """The flows the person built on a map page: read, save one, or delete one. Only for the page holding that map's
        ask token (as for questions); kept in the scan's own folder, never in the scanned repository."""
        if (rid := self._ask_run()) is None:
            return
        run = runs.find_run(rid, self.server.cache_dir)
        if run is None:
            self._json(HTTPStatus.NOT_FOUND, {"error": "that scan does not exist"})
            return
        out = Path(str(run["path"]))
        if method == "GET":
            self._json(HTTPStatus.OK, {"flows": map_ask.load_flows(out)})
            return
        try:
            length = int(self.headers.get("Content-Length") or 0)
            body = json.loads(self.rfile.read(length)) if 0 < length <= MAX_ASK_BODY else None
        except (ValueError, OSError):
            body = None
        if not (self.headers.get("Content-Type") or "").startswith("application/json") or not isinstance(body, dict):
            self._json(HTTPStatus.BAD_REQUEST, {"error": "send JSON"})
        elif method == "DELETE":
            map_ask.delete_flow(out, body.get("id"))
            self._json(HTTPStatus.OK, {"ok": True})
        elif map_ask.save_flow(out, body.get("flow")):
            self._json(HTTPStatus.OK, {"ok": True})
        else:
            self._json(HTTPStatus.BAD_REQUEST, {"error": "not a flow"})

    def _sse(self, name: str, data: dict[str, Any]) -> None:
        self.wfile.write(f"event: {name}\ndata: {json.dumps(data)}\n\n".encode("utf-8"))
        self.wfile.flush()

    def _graph_link(self, rid: str, cookie: dict[str, str]) -> None:
        """Where the scan's map page is framed from: the same server under the other loopback name (`localhost` for
        `127.0.0.1` and back). That is a different origin, so the page cannot reach this app's page or its cookie, and it
        still keeps what a sandbox would take away (storage, history). The access token rides in the address."""
        run = runs.find_run(rid, self.server.cache_dir)
        if run is None or not (Path(str(run["path"])) / FILES["graph"][0]).is_file():
            self._json(HTTPStatus.NOT_FOUND, {"error": "map_not_drawn"})  # the coding agent has not finished the map yet
            return
        with (Path(str(run["path"])) / FILES["graph"][0]).open("rb") as f:
            head = f.read(2048)
        if f'name="{PAGE_MARK_NAME}" content="{PAGE_MARK}"'.encode() not in head:
            self._json(HTTPStatus.NOT_FOUND, {"error": "stale_page"})  # written by an older engine: the app shows "rescan" instead of it
            return
        host = (self.headers.get("Host") or "").rsplit(":", 1)[0].strip("[]")
        other = "localhost" if host == "127.0.0.1" else "127.0.0.1"
        port = self.server.server_address[1]
        self._send(HTTPStatus.OK, json.dumps({"url": f"http://{other}:{port}/api/runs/{rid}/graph?t={self.server.token}"}).encode("utf-8"), "application/json", cookie)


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
        server.live.stop_all()  # a red team session lives in this process: closing the app stops it, marked stopped
        server.jobs.stop_all()  # so does a scan or an Evaluate job started from the window
        server.server_close()
    return 0
