"""Tests for request-size enforcement on the hosted upload endpoint."""

import asyncio
import unittest

from backend.main import _RunBodyLimitMiddleware


class UploadLimitTests(unittest.TestCase):
    def _run(self, middleware, messages, headers=None):
        sent = []
        iterator = iter(messages)

        async def receive():
            return next(iterator)

        async def send(message):
            sent.append(message)

        scope = {
            "type": "http",
            "method": "POST",
            "path": "/api/run",
            "headers": headers or [],
        }
        asyncio.run(middleware(scope, receive, send))
        return sent

    def test_rejects_oversized_chunked_body_without_content_length(self):
        called = []

        async def downstream(scope, receive, send):
            called.append(True)

        middleware = _RunBodyLimitMiddleware(downstream, max_bytes=5)
        sent = self._run(middleware, [
            {"type": "http.request", "body": b"123", "more_body": True},
            {"type": "http.request", "body": b"456", "more_body": False},
        ])
        self.assertEqual(sent[0]["status"], 413)
        self.assertFalse(called)

    def test_accepts_body_at_limit_and_replays_it(self):
        received = []

        async def downstream(scope, receive, send):
            received.append(await receive())
            await send({"type": "http.response.start", "status": 200, "headers": []})
            await send({"type": "http.response.body", "body": b"ok"})

        middleware = _RunBodyLimitMiddleware(downstream, max_bytes=5)
        sent = self._run(middleware, [
            {"type": "http.request", "body": b"12", "more_body": True},
            {"type": "http.request", "body": b"345", "more_body": False},
        ])
        self.assertEqual(sent[0]["status"], 200)
        self.assertEqual(received[0]["body"], b"12")

    def test_rejects_declared_oversized_body_before_reading(self):
        called = []

        async def downstream(scope, receive, send):
            called.append(True)

        middleware = _RunBodyLimitMiddleware(downstream, max_bytes=5)
        sent = self._run(
            middleware,
            [{"type": "http.request", "body": b"", "more_body": False}],
            headers=[(b"content-length", b"6")],
        )
        self.assertEqual(sent[0]["status"], 413)
        self.assertFalse(called)


if __name__ == "__main__":
    unittest.main()
