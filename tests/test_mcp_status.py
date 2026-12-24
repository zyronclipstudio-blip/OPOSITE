"""The integration page must report whether remote MCP is enabled."""
from backend.main import api_mcp_status, mcp_http_app


def test_status_endpoint_matches_mcp_configuration():
    assert api_mcp_status() == {"enabled": mcp_http_app is not None}
