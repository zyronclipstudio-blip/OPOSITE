"""Regression tests for OPOSITE's web-backend safety helpers."""

import os
import unittest
from unittest.mock import Mock, patch

os.environ.setdefault("SUPABASE_URL", "https://unit-test.invalid")
os.environ.setdefault("SUPABASE_SERVICE_ROLE_KEY", "unit-test-key")

from starlette.requests import Request

from backend import main as api


def make_request():
    return Request({
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": "POST",
        "scheme": "https",
        "path": "/api/run",
        "raw_path": b"/api/run",
        "query_string": b"",
        "headers": [],
        "client": ("192.0.2.10", 12345),
        "server": ("oposite.test", 443),
    })


class BackendSafetyTests(unittest.TestCase):
    def test_target_scope_removes_credentials_from_network_target(self):
        self.assertEqual(
            api._target_scope("auditor:Secret123@192.0.2.10"),
            "192.0.2.10",
        )
        self.assertEqual(
            api._target_scope("https://auditor:Secret123@example.test/admin"),
            "https://example.test/admin",
        )

    def test_redaction_removes_userinfo_and_sensitive_parameters(self):
        value = (
            "scan https://auditor:Secret123@example.test "
            "with api_key=abc123 and password=hunter2"
        )
        redacted = api._redact_sensitive(value)
        self.assertNotIn("Secret123", redacted)
        self.assertNotIn("abc123", redacted)
        self.assertNotIn("hunter2", redacted)
        self.assertIn("[REDACTED]", redacted)

    def test_session_exists_requires_a_persisted_session(self):
        with patch.object(api, "_supabase_configured", True), patch.object(
            api, "_table", return_value=Mock(select_match=Mock(return_value=[{"session_id": "id"}]))
        ) as table:
            self.assertTrue(api._session_exists("12345678-1234-1234-1234-123456789012"))
            table.assert_called_once_with("oposite_web_sessions")

        with patch.object(api, "_supabase_configured", True), patch.object(
            api, "_table", return_value=Mock(select_match=Mock(return_value=[]))
        ):
            self.assertFalse(api._session_exists("12345678-1234-1234-1234-123456789012"))

    def test_rate_limiter_allows_requests_under_limit(self):
        fake_table = Mock()
        fake_table.count_recent.return_value = 1
        with patch.object(api, "_supabase_configured", True), patch.object(
            api, "_table", return_value=fake_table
        ):
            result = api._rate_limit_response(
                make_request(), "run", limit=2, window_seconds=60,
                session_id="12345678-1234-1234-1234-123456789012",
            )
        self.assertIsNone(result)
        fake_table.insert.assert_called_once()

    def test_rate_limiter_rejects_requests_over_limit(self):
        fake_table = Mock()
        fake_table.count_recent.return_value = 3
        with patch.object(api, "_supabase_configured", True), patch.object(
            api, "_table", return_value=fake_table
        ):
            result = api._rate_limit_response(
                make_request(), "run", limit=2, window_seconds=60,
                session_id="12345678-1234-1234-1234-123456789012",
            )
        self.assertEqual(result.status_code, 429)

    def test_rate_limiter_fails_closed_when_storage_fails(self):
        with patch.object(api, "_supabase_configured", True), patch.object(
            api, "_table", side_effect=RuntimeError("database unavailable")
        ):
            result = api._rate_limit_response(
                make_request(), "run", limit=2, window_seconds=60,
                session_id="12345678-1234-1234-1234-123456789012",
            )
        self.assertEqual(result.status_code, 503)


if __name__ == "__main__":
    unittest.main()
