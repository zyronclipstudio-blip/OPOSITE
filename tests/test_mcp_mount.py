"""Ensure the FastAPI backend can import and mounts MCP only when enabled."""
import unittest

from backend import main as backend_main


class MCPMountTests(unittest.TestCase):
    def test_status_endpoint_matches_server_configuration(self):
        self.assertEqual(backend_main.api_mcp_status()["enabled"], backend_main.mcp_http_app is not None)

    def test_backend_imports_and_mcp_mount_matches_configuration(self):
        mounted = any(getattr(route, "path", None) == "/mcp" for route in backend_main.app.routes)
        enabled = backend_main.mcp_http_app is not None
        self.assertEqual(mounted, enabled)
        oauth_routes = [route.path for route in backend_main.app.routes if route.path.startswith("/auth")]
        self.assertEqual(bool(oauth_routes), enabled)


if __name__ == "__main__":
    unittest.main()
