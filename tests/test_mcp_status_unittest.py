"""The integration page must report whether remote MCP is enabled."""
import unittest

from backend.main import api_mcp_status, mcp_http_app


class MCPStatusTests(unittest.TestCase):
    def test_status_matches_server_configuration(self):
        self.assertEqual(
            api_mcp_status(),
            {"enabled": mcp_http_app is not None},
        )


if __name__ == "__main__":
    unittest.main()
