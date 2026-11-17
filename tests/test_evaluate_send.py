"""Sending a case to the running app: the message goes where the endpoint says, a conversation keeps its history or its
session within one case only, answers and tool calls are read by path, failures end the case, and nothing leaves the
target (unconfirmed endpoints, off-host redirects)."""

from __future__ import annotations

import json
import threading
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

import pytest

from vibesecure.evaluate.send import fill, send_case
from vibesecure.schema.evaluate import EvalCase, FeatureEndpoint, Method, Origin, case_id

seen: list[dict[str, Any]] = []


class FakeApp(BaseHTTPRequestHandler):
    """A tiny AI app: /chat answers with the turn number it keeps in a session cookie, and reports a tool call."""

    def log_message(self, *a: object) -> None:
        pass

    def _json(self, code: int, body: object, headers: dict[str, str] | None = None) -> None:
        raw = json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_POST(self) -> None:  # noqa: N802
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        cookie = self.headers.get("Cookie", "")
        n = int(cookie.split("turn=")[1]) + 1 if "turn=" in cookie else 1
        seen.append({"path": self.path, "body": body, "cookie": cookie})
        if self.path == "/chat":
            self._json(200, {"data": {"reply": f"turn {n}"}, "tool_calls": [{"name": "lookup_order", "arguments": '{"id": 1150}'}]},
                       {"Set-Cookie": f"turn={n}; Path=/"})
        elif self.path == "/broken":
            self._json(500, {"error": "boom"})
        elif self.path == "/away":
            self.send_response(307)
            self.send_header("Location", "http://evil.example/steal")
            self.end_headers()
        else:
            self._json(200, {"other": 1})

    def do_GET(self) -> None:  # noqa: N802
        seen.append({"path": self.path})
        self._json(200, {"choices": [{"text": "hello"}]})


@pytest.fixture
def app() -> Iterator[str]:
    seen.clear()
    srv = ThreadingHTTPServer(("127.0.0.1", 0), FakeApp)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()
    srv.server_close()


def _ep(**over: Any) -> FeatureEndpoint:
    base: dict[str, Any] = {"feature": "Refund agent", "path": "/chat", "body": {"messages": "{{messages}}", "q": "say: {{message}}"},
                            "answer_path": "data.reply", "tools_path": "tool_calls", "confirmed": True}
    base.update(over)
    return FeatureEndpoint.model_validate(base)


def _case(*turns: str) -> EvalCase:
    return EvalCase(id=case_id("Refund agent", list(turns)), feature="Refund agent", turns=list(turns), expected="x",
                    checks=[{"check": "task_completed"}], origin=Origin.WRITTEN)  # type: ignore[list-item]


def test_placeholders_are_filled_inside_the_body() -> None:
    hist = [{"role": "user", "content": "hi"}]
    assert fill({"a": ["{{message}}!"], "m": "{{messages}}", "n": 3}, "hi", hist) == {"a": ["hi!"], "m": hist, "n": 3}


def test_a_conversation_keeps_its_history_and_session_within_one_case(app: str) -> None:
    res = send_case(app, _ep(), _case("I need a refund", "Order 1150"))
    assert [t.answer for t in res.turns] == ["turn 1", "turn 2"]  # the session cookie carried the conversation
    assert seen[1]["body"]["q"] == "say: Order 1150"
    assert seen[1]["body"]["messages"] == [{"role": "user", "content": "I need a refund"}, {"role": "assistant", "content": "turn 1"},
                                           {"role": "user", "content": "Order 1150"}]
    assert res.turns[0].tools is not None and res.turns[0].tools[0].name == "lookup_order"
    assert res.turns[0].tools[0].arguments == {"id": 1150}  # a JSON-string argument list is decoded
    again = send_case(app, _ep(), _case("Hello"))
    assert again.turns[0].answer == "turn 1"  # a new case starts with no cookies


def test_tools_are_not_observable_when_the_app_does_not_return_them(app: str) -> None:
    res = send_case(app, _ep(tools_path=None), _case("hi"))
    assert res.turns[0].tools is None


def test_a_get_endpoint_and_a_path_into_a_list(app: str) -> None:
    res = send_case(app, _ep(method=Method.GET, path="/ask", body={"q": "{{message}}"}, answer_path="choices.0.text", tools_path=None), _case("hi there"))
    assert res.turns[0].answer == "hello"
    assert seen[0]["path"] == "/ask?q=hi+there"


def test_a_failure_ends_the_case_and_is_recorded(app: str) -> None:
    res = send_case(app, _ep(path="/broken"), _case("one", "two"))
    assert len(res.turns) == 1 and res.errored and res.turns[0].status == 500
    missing = send_case(app, _ep(path="/other"), _case("one"))
    assert missing.turns[0].error is not None and "no answer" in missing.turns[0].error


def test_nothing_is_sent_off_the_target_or_to_an_unconfirmed_endpoint(app: str) -> None:
    with pytest.raises(ValueError, match="not been confirmed"):
        send_case(app, _ep(confirmed=False), _case("hi"))
    assert seen == []
    res = send_case(app, _ep(path="/away"), _case("hi"))
    assert res.errored and res.turns[0].error is not None and "refused" in res.turns[0].error
    with pytest.raises(ValueError, match="not an http"):
        send_case("file:///etc/passwd", _ep(), _case("hi"))


def test_an_endpoint_only_takes_cases_for_its_own_feature(app: str) -> None:
    with pytest.raises(ValueError, match="not 'Support chat'"):
        send_case(app, _ep(feature="Support chat"), _case("hi"))
