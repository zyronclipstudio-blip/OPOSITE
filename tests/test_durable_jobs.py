"""Regression tests for the session-scoped durable job API."""

import os
import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch

from backend import main as api
from starlette.requests import Request


SESSION = "12345678-1234-1234-1234-123456789012"


def make_request():
    return Request({
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": "POST",
        "scheme": "https",
        "path": "/api/jobs",
        "raw_path": b"/api/jobs",
        "query_string": b"",
        "headers": [],
        "client": ("192.0.2.10", 12345),
        "server": ("oposite.test", 443),
    })


class DurableJobApiTests(unittest.TestCase):
    def setUp(self):
        self.feature_flag = patch.dict(os.environ, {"OPOSITE_DURABLE_JOBS_ENABLED": "true"})
        self.feature_flag.start()
        self.intent = SimpleNamespace(
            tool="nmap", target="example.org", risk="passive",
            description="Check the public host",
        )
        self.body = api.RunIn(
            text="check example.org", session_id=SESSION,
            permission_confirmed=False,
        )

    def tearDown(self):
        self.feature_flag.stop()

    def test_queue_is_disabled_until_worker_and_migration_are_verified(self):
        self.feature_flag.stop()
        try:
            with patch.object(api, "_rate_limit_response", return_value=None), \
                 patch.object(api, "_session_exists", return_value=True), \
                 patch.object(api, "_table") as table:
                result = api.api_create_job(self.body, make_request())
            self.assertEqual(result.status_code, 503)
            table.assert_not_called()
        finally:
            self.feature_flag.start()

    def test_passive_request_is_queued_without_running_tool_inline(self):
        table = Mock()
        table.insert.return_value = [{
            "job_id": "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
            "status": "queued",
            "created_at": "2026-12-21T00:00:00+00:00",
        }]
        with patch.object(api, "_rate_limit_response", return_value=None), \
             patch.object(api, "_session_exists", return_value=True), \
             patch.object(api, "parse", return_value=self.intent), \
             patch.object(api.registry, "is_registered", return_value=True), \
             patch.object(api.registry, "binary_for", return_value=None), \
             patch.object(api, "_table", return_value=table), \
             patch.object(api.registry, "run") as run:
            result = api.api_create_job(self.body, make_request())

        self.assertTrue(result["ok"])
        self.assertEqual(result["status"], "queued")
        self.assertEqual(result["tool"], "nmap")
        self.assertEqual(table.insert.call_args.args[0]["session_id"], SESSION)
        run.assert_not_called()

    def test_active_job_requires_explicit_confirmation(self):
        self.intent.risk = "active"
        with patch.object(api, "_rate_limit_response", return_value=None), \
             patch.object(api, "_session_exists", return_value=True), \
             patch.object(api, "parse", return_value=self.intent), \
             patch.object(api.registry, "is_registered", return_value=True), \
             patch.object(api, "_is_authorized") as authorized, \
             patch.object(api, "_table") as table:
            result = api.api_create_job(self.body, make_request())

        self.assertFalse(result["ok"])
        self.assertTrue(result["needs_permission_confirmation"])
        authorized.assert_not_called()
        table.assert_not_called()

    def test_active_job_requires_session_authorization_after_confirmation(self):
        self.intent.risk = "active"
        self.body.permission_confirmed = True
        with patch.object(api, "_rate_limit_response", return_value=None), \
             patch.object(api, "_session_exists", return_value=True), \
             patch.object(api, "parse", return_value=self.intent), \
             patch.object(api.registry, "is_registered", return_value=True), \
             patch.object(api, "_is_authorized", return_value=False), \
             patch.object(api, "_table") as table:
            result = api.api_create_job(self.body, make_request())

        self.assertFalse(result["ok"])
        self.assertTrue(result["needs_authorization"])
        table.assert_not_called()

    def test_uploaded_workspaces_are_not_silently_discarded(self):
        self.body.files = [
            api.WorkspaceFileIn(path="src/main.py", content_base64="eA==")
        ]
        with patch.object(api, "_rate_limit_response", return_value=None), \
             patch.object(api, "_session_exists", return_value=True), \
             patch.object(api, "parse", return_value=self.intent), \
             patch.object(api.registry, "is_registered", return_value=True), \
             patch.object(api, "_table") as table:
            result = api.api_create_job(self.body, make_request())

        self.assertFalse(result["ok"])
        self.assertTrue(result["workspace_not_supported"])
        table.assert_not_called()


if __name__ == "__main__":
    unittest.main()
