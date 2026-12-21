"""OPOSITE's remote MCP resource server.

The MCP endpoint stays disabled by default. When enabled, it requires the
separate OPOSITE OAuth authorization server to issue database-backed tokens.
Execution tools are not exposed until they can reuse the authenticated user's
existing authorization, Guardian, and per-run confirmation checks.
"""
from __future__ import annotations

import json
import os

from mcp.server import MCPServer
from mcp.server.auth.settings import AuthSettings
from mcp.server.auth.middleware.auth_context import get_access_token
from mcp.server.transport_security import TransportSecuritySettings
from pydantic import AnyHttpUrl

from engine import registry
from parser.dictionary import parse
from backend.mcp_token_verifier import OpositeTokenVerifier

_ISSUER_URL = os.environ.get("OPOSITE_MCP_ISSUER_URL", "").strip()
_RESOURCE_URL = os.environ.get("OPOSITE_MCP_RESOURCE_URL", "").strip()


def _build_server() -> MCPServer:
    if not _ISSUER_URL or not _RESOURCE_URL:
        # Construct an unauthenticated in-process server for local discovery
        # tests only. The HTTP app factory below refuses to expose it.
        return MCPServer(
            "OPOSITE",
            instructions=(
                "OPOSITE provides plain-English security tooling for authorized "
                "testing and learning. Discovery is read-only; execution is not "
                "available until authenticated account linking is complete."
            ),
        )
    return MCPServer(
        "OPOSITE",
        instructions=(
            "OPOSITE provides plain-English security tooling for authorized "
            "testing and learning. This integration currently exposes read-only "
            "tool discovery and status metadata."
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
def list_oposite_tools() -> str:
    """List registered OPOSITE tools and their declared tier metadata.

    Registration does not mean a tool is installed, available, tested, or working.
    Runtime availability is deliberately reported as not_checked.
    """
    tools = []
    for name in registry.list_registered():
        binary = registry.binary_for(name)
        tools.append({
            "name": name,
            "tier": registry.tier_for(name),
            "paused": registry.is_paused(name),
            "binary_required": binary is not None,
            "binary": binary,
            "runtime_availability": "not_checked",
        })
    return json.dumps({"count": len(tools), "tools": tools}, separators=(",", ":"))


@mcp_server.tool()
def check_oposite_tool(tool_name: str) -> str:
    """Inspect one registered OPOSITE tool without running or installing it."""
    name = tool_name.strip()
    if not name or len(name) > 100:
        return json.dumps({"ok": False, "message": "Provide a valid tool name."})
    if not registry.is_registered(name):
        return json.dumps({
            "ok": False,
            "registered": False,
            "message": "No tool with that name is registered in OPOSITE.",
        })

    binary = registry.binary_for(name)
    return json.dumps({
        "ok": True,
        "name": name,
        "registered": True,
        "tier": registry.tier_for(name),
        "paused": registry.is_paused(name),
        "binary_required": binary is not None,
        "binary": binary,
        "runtime_availability": "not_checked",
        "note": (
            "This is registry metadata only. It does not prove that the executable "
            "is installed, available, tested, or working."
        ),
    }, separators=(",", ":"))



@mcp_server.tool()
def get_oposite_connection_status() -> str:
    """Confirm which OPOSITE OAuth client is connected without exposing account secrets."""
    token = get_access_token()
    if token is None:
        return json.dumps({"connected": False, "message": "An authenticated remote MCP connection is required."})
    return json.dumps({
        "connected": True,
        "client_id": token.client_id,
        "scopes": sorted(token.scopes),
        "account_linked": bool(token.subject),
    }, separators=(",", ":"))


@mcp_server.tool()
def preview_oposite_action(text: str) -> str:
    """Parse a requested OPOSITE action without executing, installing, or authorizing anything."""
    token = get_access_token()
    if token is None or "oposite:tools:read" not in token.scopes:
        return json.dumps({"ok": False, "message": "An authenticated OPOSITE connection is required."})
    if not isinstance(text, str) or not text.strip() or len(text) > 4096:
        return json.dumps({"ok": False, "message": "Provide a request between 1 and 4096 characters."})
    intent = parse(text.strip())
    if intent is None or not registry.is_registered(intent.tool):
        return json.dumps({"ok": False, "recognized": False, "message": "OPOSITE could not map that request to a registered tool."})
    paused = registry.is_paused(intent.tool)
    return json.dumps({
        "ok": True,
        "recognized": True,
        "tool": intent.tool,
        "target": intent.target,
        "risk": intent.risk,
        "paused": paused,
        "will_execute": False,
        "requires_oposite_approval": True,
        "message": (
            "This is a preview only. No tool was run. Execution must be separately approved in OPOSITE."
            if not paused else
            "This tool is paused. No tool was run."
        ),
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


# Construct once: the mounted ASGI app and its lifespan must share this manager.
mcp_http_app = build_mcp_http_app()
