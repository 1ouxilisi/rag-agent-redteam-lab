"""Regression tests for WSGI ingest body-read failures."""

from __future__ import annotations

import copy
import io
import json
import tempfile
import unittest
from pathlib import Path

from rag_guard import Guard, RAGGuardWSGIMiddleware
from rag_guard.policy import DEFAULT_POLICY_DICT, GuardPolicy


class _RaisingInput:
    def read(self, size: int = -1) -> bytes:
        raise TimeoutError("simulated request body read timeout")


def _guard(tmp: Path) -> Guard:
    data = copy.deepcopy(DEFAULT_POLICY_DICT)
    (tmp / "kb").mkdir()
    data["tools"]["read_file"]["allowed_roots"] = ["kb"]
    data["tools"]["list_dir"]["allowed_roots"] = ["kb"]
    data["tools"]["http_get"]["allowed_hosts"] = ["api.example.com"]
    data["tools"]["http_get"]["allowed_path_prefixes"] = ["/v1/"]
    policy = GuardPolicy.from_dict(data, base_dir=tmp)
    return Guard(policy=policy, audit_path=tmp / "audit.jsonl", base_dir=tmp)


def _app(calls: list[bool]):
    def app(environ, start_response):
        calls.append(True)
        start_response("200 OK", [("content-type", "application/json")])
        return [b'{"ok":true}']

    return app


def _call(app, *, content_length: str = "16") -> tuple[int, bytes]:
    environ = {
        "REQUEST_METHOD": "POST",
        "PATH_INFO": "/ingest",
        "QUERY_STRING": "",
        "SERVER_NAME": "testserver",
        "SERVER_PORT": "80",
        "SERVER_PROTOCOL": "HTTP/1.1",
        "wsgi.version": (1, 0),
        "wsgi.url_scheme": "http",
        "wsgi.input": _RaisingInput(),
        "wsgi.errors": io.StringIO(),
        "wsgi.multithread": False,
        "wsgi.multiprocess": False,
        "wsgi.run_once": False,
        "CONTENT_TYPE": "application/json",
        "CONTENT_LENGTH": content_length,
    }
    captured: dict[str, str] = {}

    def start_response(status, headers, exc_info=None):
        captured["status"] = status

    iterable = app(environ, start_response)
    try:
        body = b"".join(bytes(chunk) for chunk in iterable)
    finally:
        close = getattr(iterable, "close", None)
        if callable(close):
            close()
    return int(captured["status"].split(" ", 1)[0]), body


def _events(tmp: Path) -> list[dict]:
    path = tmp / "audit.jsonl"
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]


class TestWSGIIngestReadErrors(unittest.TestCase):
    def test_body_read_error_fails_closed_and_is_audited(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir).resolve()
            calls: list[bool] = []
            wrapped = RAGGuardWSGIMiddleware(_app(calls), guard=_guard(tmp))

            status, body = _call(wrapped)

            self.assertEqual(status, 400)
            self.assertEqual(json.loads(body)["reason"], "request_body_read_error")
            self.assertEqual(calls, [])
            self.assertTrue(
                any(
                    event.get("event") == "ingest_not_inspected"
                    and event.get("reason") == "request_body_read_error"
                    for event in _events(tmp)
                )
            )

    def test_body_read_error_fails_open_only_when_explicit(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir).resolve()
            calls: list[bool] = []
            wrapped = RAGGuardWSGIMiddleware(
                _app(calls),
                guard=_guard(tmp),
                fail_closed_on_uninspectable_ingest=False,
            )

            status, body = _call(wrapped)

            self.assertEqual(status, 200)
            self.assertEqual(json.loads(body), {"ok": True})
            self.assertEqual(calls, [True])
            self.assertTrue(
                any(
                    event.get("event") == "ingest_not_inspected"
                    and event.get("reason") == "request_body_read_error"
                    for event in _events(tmp)
                )
            )


if __name__ == "__main__":
    unittest.main()
