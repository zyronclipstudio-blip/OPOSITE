"""The optional remote MCP endpoint has connection-status access only."""

import json
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from backend import mcp_server as mcp_module


class MCPReadOnlyStatusTests(unittest.TestCase):
    def test_status_reports_unauthenticated_connection_without_actions(self):
        with patch.object(mcp_module, "get_access_token", return_value=None):
            payload = json.loads(mcp_module.get_oposite_connection_status())
        self.assertFalse(payload["connected"])
        self.assertEqual(payload["scanner_execution"], "not_available")

    def test_status_reports_account_link_without_scanner_permissions(self):
        token = SimpleNamespace(
            client_id="test-client",
            scopes=["oposite:tools:read"],
            subject="user-123",
        )
        with patch.object(mcp_module, "get_access_token", return_value=token):
            payload = json.loads(mcp_module.get_oposite_connection_status())
        self.assertTrue(payload["connected"])
        self.assertTrue(payload["account_linked"])
        self.assertEqual(payload["scopes"], ["oposite:tools:read"])
        self.assertEqual(payload["scanner_execution"], "not_available")

    def test_mcp_server_defines_no_scanner_or_approval_actions(self):
        from pathlib import Path
        source = Path(mcp_module.__file__).read_text(encoding="utf-8")
        for retired in (
            "list_oposite_tools",
            "check_oposite_tool",
            "preview_oposite_action",
            "request_oposite_action_approval",
            "execute_approved_oposite_action",
            "registry.run(",
        ):
            with self.subTest(retired=retired):
                self.assertNotIn(retired, source)


if __name__ == "__main__":
    unittest.main()
