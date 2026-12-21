"""Ensure the FastAPI backend can import and mounts MCP only when enabled."""
import unittest

from backend import main as backend_main


class MCPMountTests(unittest.TestCase):
    def test_backend_imports_and_mcp_mount_matches_configuration(self):
        mounted = any(getattr(route, "path", None) == "/mcp" for route in backend_main.app.routes)
        self.assertEqual(mounted, backend_main.mcp_http_app is not None)


if __name__ == "__main__":
    unittest.main()
