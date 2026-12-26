"""Regression checks that hosted MCP action execution stays disabled."""

import json
import unittest

from backend import main, mcp_server


class MCPGuardedExecutionBridgeTests(unittest.TestCase):
    def test_backend_has_no_remote_execution_callback(self):
        self.assertFalse(hasattr(main, "_run_mcp_approved_action"))
        self.assertFalse(hasattr(mcp_server, "configure_execution_handler"))

    def test_remote_mcp_action_endpoints_are_disabled(self):
        request = json.loads(mcp_server.request_oposite_action_approval("scan example.com"))
        execute = json.loads(
            mcp_server.execute_approved_oposite_action("not-a-real-approval")
        )
        self.assertTrue(request["remote_execution_disabled"])
        self.assertTrue(execute["remote_execution_disabled"])
        self.assertFalse(execute["executed"])

    def test_hosted_api_rejects_tool_execution(self):
        from unittest.mock import patch
        from backend import main as api

        body = api.RunIn(text="scan example.com", session_id="local-first-test")
        with patch.object(api, "_is_hosted_runtime", return_value=True), patch.object(
            api.registry, "run"
        ) as run:
            response = api.api_run(body, None)
        self.assertEqual(response.status_code, 403)
        run.assert_not_called()


if __name__ == "__main__":
    unittest.main()
