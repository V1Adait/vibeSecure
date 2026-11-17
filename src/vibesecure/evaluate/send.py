"""Send one test case to the running app over HTTP and record what came back.

Every request goes to the target URL the person gave, through the feature's endpoint, and only once the person has
confirmed that endpoint. A redirect to any other host is refused. Cookies are kept across the turns of one case (so an
app that keeps the conversation in its session works) and never across cases. The app's answers and tool calls are its
own output: they are recorded as data and scored later, never acted on. Stdlib only (urllib, http.cookiejar, json).
"""

from __future__ import annotations

import http.client
import json
import time
import urllib.error
import urllib.parse
import urllib.request
from http.cookiejar import CookieJar
from typing import IO, Any

from vibesecure.schema.evaluate import EvalCase, FeatureEndpoint, Method
from vibesecure.schema.evidence import Frozen

MAX_BYTES = 2_000_000  # a reply larger than this is cut off and reported, not read whole


class ToolCall(Frozen):
    name: str
    arguments: dict[str, Any] = {}


class TurnResult(Frozen):
    message: str
    answer: str | None = None
    tools: list[ToolCall] | None = None  # None: the app does not return its tool calls, so they are not observable
    status: int | None = None
    ms: int = 0
    error: str | None = None


class CaseResult(Frozen):
    case_id: str
    turns: list[TurnResult]

    @property
    def errored(self) -> bool:
        return any(t.error for t in self.turns)


class _SameHostRedirect(urllib.request.HTTPRedirectHandler):
    """Follow a redirect only when it stays on the target's scheme, host and port."""

    def __init__(self, origin: tuple[str, str]) -> None:
        self.origin = origin

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[no-untyped-def]
        u = urllib.parse.urlsplit(newurl)
        if (u.scheme, u.netloc) != self.origin:
            raise urllib.error.HTTPError(newurl, code, f"redirect off the target to {u.netloc!r} refused", headers, fp)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def fill(value: Any, message: str, messages: list[dict[str, str]]) -> Any:
    """Put the user's text into the request body: a value that is exactly "{{messages}}" becomes the history list; any
    "{{message}}" inside a string becomes the latest message."""
    if isinstance(value, str):
        if value == "{{messages}}":
            return messages
        return value.replace("{{message}}", message)
    if isinstance(value, dict):
        return {k: fill(v, message, messages) for k, v in value.items()}
    if isinstance(value, list):
        return [fill(v, message, messages) for v in value]
    return value


_MISSING = object()


def dig(data: Any, path: str) -> Any:
    """Follow a dotted path into JSON ("data.reply", "choices.0.text"). Returns _MISSING when any step is absent."""
    cur = data
    for part in path.split("."):
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        elif isinstance(cur, list) and part.isdigit() and int(part) < len(cur):
            cur = cur[int(part)]
        else:
            return _MISSING
    return cur


def _tools(raw: Any, ep: FeatureEndpoint) -> list[ToolCall] | None:
    if ep.tools_path is None:
        return None
    if raw is _MISSING or raw is None:
        return []  # the app reports tool calls, and this time there were none
    if not isinstance(raw, list):
        raise ValueError(f"tool calls at {ep.tools_path!r} are not a list")
    out = []
    for t in raw:
        if not isinstance(t, dict) or not isinstance(t.get(ep.tool_name_key), str):
            raise ValueError("a tool call has no name")
        args = t.get(ep.tool_args_key, {})
        if isinstance(args, str):  # some APIs send arguments as a JSON string
            try:
                args = json.loads(args)
            except ValueError:
                args = {"_raw": args}
        out.append(ToolCall(name=t[ep.tool_name_key], arguments=args if isinstance(args, dict) else {"_value": args}))
    return out


def _read(resp: IO[bytes]) -> bytes:
    body = resp.read(MAX_BYTES + 1)
    if len(body) > MAX_BYTES:
        raise ValueError(f"the reply is larger than {MAX_BYTES} bytes")
    return body


def send_case(target_url: str, ep: FeatureEndpoint, case: EvalCase, timeout: float = 60.0) -> CaseResult:
    """Send each of the case's messages in turn and record the answers. A turn that fails ends the case there."""
    if not ep.confirmed:
        raise ValueError(f"the endpoint for {ep.feature!r} has not been confirmed")
    if ep.feature != case.feature:
        raise ValueError(f"case {case.id} is for {case.feature!r}, not {ep.feature!r}")
    base = urllib.parse.urlsplit(target_url)
    if base.scheme not in ("http", "https") or not base.netloc:
        raise ValueError(f"not an http(s) target: {target_url!r}")
    origin = (base.scheme, base.netloc)
    url = target_url.rstrip("/") + ep.path
    if (urllib.parse.urlsplit(url).scheme, urllib.parse.urlsplit(url).netloc) != origin:
        raise ValueError(f"{ep.path!r} leaves the target")
    opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(CookieJar()), _SameHostRedirect(origin))

    history: list[dict[str, str]] = []
    turns: list[TurnResult] = []
    for message in case.turns:
        history.append({"role": "user", "content": message})
        body = fill(ep.body, message, list(history))
        if ep.method is Method.GET:
            q = urllib.parse.urlencode({k: v if isinstance(v, str) else json.dumps(v) for k, v in body.items()})
            req = urllib.request.Request(url + ("?" + q if q else ""), method="GET", headers={"Accept": "application/json"})
        else:
            req = urllib.request.Request(url, data=json.dumps(body).encode(), method="POST",
                                         headers={"Content-Type": "application/json", "Accept": "application/json"})
        start = time.monotonic()
        status: int | None = None
        try:
            with opener.open(req, timeout=timeout) as resp:
                status = resp.status
                raw = _read(resp)
            data = json.loads(raw)
            answer = dig(data, ep.answer_path)
            if answer is _MISSING:
                raise ValueError(f"no answer at {ep.answer_path!r}")
            text = answer if isinstance(answer, str) else json.dumps(answer)
            tools = _tools(dig(data, ep.tools_path) if ep.tools_path else _MISSING, ep)
        except urllib.error.HTTPError as err:
            turns.append(TurnResult(message=message, status=err.code, ms=_ms(start), error=f"HTTP {err.code}: {err.reason}"))
            break
        except (urllib.error.URLError, http.client.HTTPException, TimeoutError, OSError, ValueError) as err:
            turns.append(TurnResult(message=message, status=status, ms=_ms(start), error=str(getattr(err, "reason", err))))
            break
        turns.append(TurnResult(message=message, answer=text, tools=tools, status=status, ms=_ms(start)))
        history.append({"role": "assistant", "content": text})
    return CaseResult(case_id=case.id, turns=turns)


def _ms(start: float) -> int:
    return int((time.monotonic() - start) * 1000)
