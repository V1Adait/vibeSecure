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
import threading
import webbrowser
from time import perf_counter
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

from vibesecure.attack import store as attack_store
from vibesecure.attack.approve import write_decision
from vibesecure.cache.content_hash_cache import default_cache_dir
from vibesecure.cli import agent_runner, chats, map_ask, memory, runs
from vibesecure.cli.settings import DEFAULTS, load_settings, save_settings
from vibesecure.report.fix_prompt import fix_prompt
from vibesecure.report.html import HTML_FILE, PAGE_MARK, PAGE_MARK_NAME
from vibesecure.report.json_report import REPORT_FILE, SUMMARY_FILE

# the key the browser asks for -> (file name in the scan folder, content type)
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
        if url.path == "/api/flows":  # the map page asks for flows saved on the server; this one saves none
            if self._ask_run() is not None:
                self._json(HTTPStatus.OK, {"flows": []})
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
        elif len(parts) == 4 and parts[:2] == ["api", "runs"] and parts[3] in FILES:
            self._run_file(parts[2], parts[3], cookie)
        elif len(parts) >= 4 and parts[:2] == ["api", "runs"] and parts[3] == "chats":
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
        else:
            self._json(HTTPStatus.NOT_FOUND, {"error": "not found"})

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

    def do_POST(self) -> None:  # noqa: N802 (the name the base class calls)
        """Ask a question (a new conversation, or the next question in one), or withdraw the open one."""
        parts = [p for p in urlparse(self.path).path.split("/") if p]
        if parts[:2] == ["api", "memory"]:
            self._memory_write("POST", parts[2:])
            return
        if parts == ["api", "ask"]:
            self._ask()
            return
        if len(parts) == 4 and parts[:2] == ["api", "attacks"] and parts[3] in ("approve", "reject"):
            self._attack_decide(parts[2], parts[3] == "approve")
            return
        if parts == ["api", "cancel"]:
            if (rid := self._ask_run()) is not None:
                with self.server._lock:
                    stop = self.server.asking.get(rid)
                if stop is not None:
                    stop.set()
                self._json(HTTPStatus.OK, {"ok": True})
            return
        if not (len(parts) in (4, 6) and parts[:2] == ["api", "runs"] and parts[3] == "chats"):
            self._json(HTTPStatus.NOT_FOUND, {"error": "not found"})
            return
        if (body := self._write_body()) is None:
            return
        out_dir = self._run_dir(parts[2])
        if out_dir is None:
            self._json(HTTPStatus.NOT_FOUND, {"error": "that run does not exist"})
            return
        try:
            if len(parts) == 6 and parts[5] == "cancel":
                self._json(HTTPStatus.OK, chats.cancel(out_dir, parts[4], self.server.cache_dir))
            elif len(parts) == 4:
                # the page may pick the route for one question; Settings holds the default
                asked = body.get("route")
                route = asked if asked in chats.ROUTES else str(load_settings(self._cache_dir())["chat_route"])
                if route == "launch" and not agent_runner.available("claude-code"):
                    self._json(HTTPStatus.CONFLICT, {"error": "no_agent"})
                    return
                cid = body.get("conversation_id")
                self._json(HTTPStatus.OK, chats.ask(out_dir, body.get("text"), route, cid=cid if isinstance(cid, str) else None, cache_dir=self.server.cache_dir))
            else:
                self._json(HTTPStatus.NOT_FOUND, {"error": "not found"})
        except chats.ChatError as exc:
            self._json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})

    def do_DELETE(self) -> None:  # noqa: N802 (the name the base class calls)
        parts = [p for p in urlparse(self.path).path.split("/") if p]
        if len(parts) == 3 and parts[:2] == ["api", "memory"]:
            self._memory_write("DELETE", parts[2:])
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
        """/api/runs/<id>/chats, /chats/<cid>, and /chats/<cid>/stream (the key route's answer, as server-sent events)."""
        out_dir = self._run_dir(parts[2])
        try:
            if out_dir is None:
                raise chats.ChatError("that run does not exist")
            if len(parts) == 4:
                self._json(HTTPStatus.OK, chats.list_chats(out_dir, self.server.cache_dir))
            elif len(parts) == 5:
                self._json(HTTPStatus.OK, chats.get(out_dir, parts[4], self.server.cache_dir))
            elif len(parts) == 6 and parts[5] == "stream":
                self._stream(out_dir, parts[4])
            else:
                self._json(HTTPStatus.NOT_FOUND, {"error": "not found"})
        except chats.ChatError as exc:
            self._json(HTTPStatus.NOT_FOUND, {"error": str(exc)})

    def _event(self, data: dict[str, str]) -> None:
        self.wfile.write(b"data: " + json.dumps(data).encode("utf-8") + b"\n\n")
        self.wfile.flush()

    def _stream(self, out_dir: Path, cid: str) -> None:
        chat = chats.get(out_dir, cid, self.server.cache_dir)
        waiting, route = chats.next_waiting(chat), chat.get("route")
        if waiting is None or route != "launch" or not self.server.begin_stream(cid):
            self._json(HTTPStatus.CONFLICT, {"error": "nothing to stream"})
            return
        try:
            self._stream_launch(out_dir, cid, chat, waiting)
        finally:
            self.server.end_stream(cid)

    def _sse_headers(self) -> None:
        self.send_response(HTTPStatus.OK)
        for k, v in {"Content-Type": "text/event-stream", "Cache-Control": "no-store", "X-Accel-Buffering": "no", "X-Content-Type-Options": "nosniff"}.items():
            self.send_header(k, v)
        self.end_headers()

    def _stream_launch(self, out_dir: Path, cid: str, chat: dict[str, Any], waiting: dict[str, Any]) -> None:
        """The launch route: the person's own coding agent is started, read-only, inside the scan folder, and its answer is streamed.
        The agent's own plan pays, so the call is traced with the cost the agent reports."""
        from vibesecure.cli import agent_runner, chat_model

        self._sse_headers()
        summary = chats.latest_summary(out_dir, cid, self.server.cache_dir)
        covered = summary["upto_message_id"] if summary else 0
        earlier = [m for m in chat["messages"][:-1] if m["id"] > covered]
        user = chat_model.build_user(out_dir, str(waiting["text"]), earlier, summary["text"] if summary else "", memory.notes_text(self.server.cache_dir))
        prompt = chat_model.AGENT_PREFIX + "\n\n" + user
        started, began = chats.now(), perf_counter()
        trace: dict[str, Any] = {"model": "claude-code", "prompt": prompt, "message_id": waiting["id"]}
        outcome, text = "interrupted", ""
        events = agent_runner.run("claude-code", prompt, out_dir)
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
        self._send(HTTPStatus.OK, attack_page(run).encode("utf-8"), "text/html; charset=utf-8", cookie)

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
        try:
            if body.get("mode", "ask") != "ask":
                self._sse("failure", {"code": "cli_error", "message": "Only questions can be asked from this map for now."})
            elif run is None or repo is None or not repo.is_dir():
                self._sse("failure", {"code": "cli_error", "message": "The scanned folder is not on this machine any more."})
            elif not agent_runner.available("claude-code"):
                self._sse("failure", {"code": "cli_missing", "message": "Claude Code was not found."})
            else:
                events = map_ask.answer(Path(str(run["path"])), str(repo), question, talk.earlier(session), stop=stop)
                for name, data in events:
                    if name == "answer":
                        talk.add(session, question, str(data.get("answer") or ""))
                        data = {**data, "session": session}
                    self._sse(name, data)
        except (BrokenPipeError, ConnectionError):
            pass  # the page went away
        finally:
            if events is not None:
                events.close()  # stops the agent if the page left before it finished
            self.server.end_ask(rid, stop)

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
        server.server_close()
    return 0
