"""OPOSITE's read-only MCP discovery layer.

Execution is intentionally not exposed here yet. The current web backend uses
anonymous sessions rather than authenticated user accounts, so a public MCP
client cannot safely be mapped to an individual OPOSITE user. Tool execution
must wait for account linking/OAuth and must reuse the existing /api/run and
Guardian checks.
"""
from __future__ import annotations

import json
import os

from mcp.server import MCPServer
from mcp.server.transport_security import TransportSecuritySettings

from engine import registry

mcp_server = MCPServer(
    "OPOSITE",
    instructions=(
        "OPOSITE provides plain-English security tooling for authorized testing "
        "and learning. This initial MCP integration is read-only: it can discover "
        "registered tools and inspect their declared metadata, but cannot execute scans."
    ),
)

@mcp_server.tool()
def list_oposite_tools() -> str:
    """List OPOSITE's registered tools and declared tier metadata.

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


def build_mcp_http_app():
    """Build the remote Streamable HTTP app only when explicitly enabled."""
    if os.environ.get("OPOSITE_MCP_ENABLED", "").lower() != "true":
        return None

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
