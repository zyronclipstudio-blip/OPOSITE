import unittest
from types import SimpleNamespace
from unittest.mock import patch

from backend import main


class MCPGuardedExecutionBridgeTests(unittest.TestCase):
    def test_passive_approved_action_uses_normal_api_run_pipeline(self):
        approval = {
            "execution_session_id": "00000000-0000-4000-8000-000000000002",
            "request_text": "check example.com for security headers",
            "user_id": "00000000-0000-4000-8000-000000000001",
            "tool": "headers_scan",
            "target": "example.com",
            "risk": "passive",
        }
        run_result = SimpleNamespace(ok=True, findings=[{"title": "Headers checked"}], error=None)
        with (
            patch.object(main, "_rate_limit_response", return_value=None),
            patch.object(main, "_session_exists", return_value=True),
            patch.object(main.registry, "is_registered", return_value=True),
            patch.object(main.registry, "is_paused", return_value=False),
            patch.object(main.registry, "binary_for", return_value=None),
            patch.object(main.registry, "run", return_value=run_result) as registry_run,
            patch.object(main, "format_result", return_value="formatted"),
        ):
            result = main._run_mcp_approved_action(approval)

        self.assertTrue(result["ok"])
        self.assertEqual(result["tool"], "headers_scan")
        self.assertEqual(result["target"], "example.com")
        registry_run.assert_called_once_with("headers_scan", "example.com")

    def test_active_approved_action_still_requires_session_target_authorization(self):
        approval = {
            "execution_session_id": "00000000-0000-4000-8000-000000000002",
            "request_text": "scan example.com for open ports",
            "user_id": "00000000-0000-4000-8000-000000000001",
            "tool": "port_scan",
            "target": "example.com",
            "risk": "active",
        }
        with (
            patch.object(main, "_rate_limit_response", return_value=None),
            patch.object(main, "_session_exists", return_value=True),
            patch.object(main, "_is_authorized", return_value=False),
            patch.object(main.registry, "is_registered", return_value=True),
            patch.object(main.registry, "is_paused", return_value=False),
            patch.object(main.registry, "binary_for", return_value=None),
            patch.object(main.registry, "run") as registry_run,
        ):
            result = main._run_mcp_approved_action(approval)

        self.assertFalse(result["ok"])
        self.assertIn("authorization", result["message"].lower())
        registry_run.assert_not_called()

    def test_approval_mismatch_is_rejected_before_api_run(self):
        approval = {
            "execution_session_id": "00000000-0000-4000-8000-000000000002",
            "request_text": "scan example.com for open ports",
            "user_id": "00000000-0000-4000-8000-000000000001",
            "tool": "headers_scan",
            "target": "example.com",
            "risk": "active",
        }
        with patch.object(main.registry, "run") as registry_run:
            result = main._run_mcp_approved_action(approval)
        self.assertFalse(result["ok"])
        self.assertIn("no longer matches", result["message"].lower())
        registry_run.assert_not_called()


if __name__ == "__main__":
    unittest.main()
