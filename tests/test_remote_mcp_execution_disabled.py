"""Remote MCP action entry points are disabled in the local-first desktop build."""

import json
import unittest

from backend import mcp_server


class RemoteMCPExecutionDisabledTests(unittest.TestCase):
    def test_remote_action_approval_requests_are_disabled(self):
        result = json.loads(mcp_server.request_oposite_action_approval("scan example.com for open ports"))
        self.assertFalse(result["ok"])
        self.assertTrue(result["remote_execution_disabled"])

    def test_remote_approved_action_execution_is_disabled(self):
        result = json.loads(mcp_server.execute_approved_oposite_action("not-a-real-id"))
        self.assertFalse(result["ok"])
        self.assertFalse(result["executed"])
        self.assertTrue(result["remote_execution_disabled"])


if __name__ == "__main__":
    unittest.main()
