"""Optional remote MCP endpoint exposing connection status only.

OPOSITE does not remotely discover, approve, or execute security tools.
Tool discovery and package installation belong to the Windows desktop app
and the user's local Kali Linux environment.
"""
from __future__ import annotations

import json
import os

from mcp.server import MCPServer
from mcp.server.auth.settings import AuthSettings
from mcp.server.auth.middleware.auth_context import get_access_token
from mcp.server.transport_security import TransportSecuritySettings
from pydantic import AnyHttpUrl

from backend.mcp_token_verifier import OpositeTokenVerifier

_ISSUER_URL = os.environ.get("OPOSITE_MCP_ISSUER_URL", "").strip()
_RESOURCE_URL = os.environ.get("OPOSITE_MCP_RESOURCE_URL", "").strip()


def _build_server() -> MCPServer:
    if not _ISSUER_URL or not _RESOURCE_URL:
        return MCPServer(
            "OPOSITE",
            instructions=(
                "OPOSITE remote MCP provides connection status only. It cannot "
                "enumerate, approve, install, or execute security tools."
            ),
        )
    return MCPServer(
        "OPOSITE",
        instructions=(
            "OPOSITE remote MCP provides read-only connection status only. "
            "All security tools run locally under the user's direct control in Kali Linux."
        ),
        token_verifier=OpositeTokenVerifier(resource_url=_RESOURCE_URL),
        auth=AuthSettings(
            issuer_url=AnyHttpUrl(_ISSUER_URL),
            resource_server_url=AnyHttpUrl(_RESOURCE_URL),
            required_scopes=["oposite:tools:read"],
            validate_token_resource=True,
        ),
    )


mcp_server = _build_server()


@mcp_server.tool()
def get_oposite_connection_status() -> str:
    """Report the authenticated OPOSITE connection without exposing secrets."""
    token = get_access_token()
    if token is None:
        return json.dumps({
            "connected": False,
            "message": "An authenticated remote MCP connection is required.",
            "scanner_execution": "not_available",
        }, separators=(",", ":"))
    return json.dumps({
        "connected": True,
        "client_id": token.client_id,
        "scopes": sorted(token.scopes),
        "account_linked": bool(token.subject),
        "scanner_execution": "not_available",
    }, separators=(",", ":"))


def build_mcp_http_app():
    """Build the remote Streamable HTTP app only when explicitly enabled."""
    if os.environ.get("OPOSITE_MCP_ENABLED", "").lower() != "true":
        return None
    if not _ISSUER_URL or not _RESOURCE_URL:
        raise RuntimeError(
            "OPOSITE_MCP_ENABLED requires OPOSITE_MCP_ISSUER_URL and "
            "OPOSITE_MCP_RESOURCE_URL; refusing to expose an unauthenticated MCP server."
        )
    hosts = [
        value.strip()
        for value in os.environ.get("OPOSITE_MCP_ALLOWED_HOSTS", "").split(",")
        if value.strip()
    ]
    if not hosts:
        raise RuntimeError(
            "OPOSITE_MCP_ENABLED requires OPOSITE_MCP_ALLOWED_HOSTS; refusing "
            "to expose MCP without an explicit Host allowlist."
        )
    security = TransportSecuritySettings(allowed_hosts=hosts)
    return mcp_server.streamable_http_app(
        streamable_http_path="/",
        transport_security=security,
    )


mcp_http_app = build_mcp_http_app()
