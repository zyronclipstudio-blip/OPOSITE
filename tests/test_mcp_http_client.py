import json
import time
import unittest

import httpx2
from fastapi import FastAPI
from mcp import Client
from mcp.client.streamable_http import streamable_http_client
from mcp.server import MCPServer
from mcp.server.auth.provider import AccessToken, TokenVerifier
from mcp.server.auth.settings import AuthSettings
from mcp.server.transport_security import TransportSecuritySettings
from pydantic import AnyHttpUrl

from backend import mcp_server as oposite_mcp


RESOURCE_URL = "https://oposite.example/mcp/"


class _StaticTokenVerifier(TokenVerifier):
    """Test-only verifier. No real account or database credentials are used."""

    async def verify_token(self, token: str) -> AccessToken | None:
        if token != "ci-test-access-token":
            return None
        return AccessToken(
            token=token,
            client_id="ci-test-client",
            scopes=["oposite:tools:read"],
            expires_at=int(time.time()) + 60,
            resource=RESOURCE_URL,
            subject="ci-test-user",
        )


def _build_test_app() -> tuple[FastAPI, MCPServer]:
    server = MCPServer(
        "OPOSITE",
        instructions="CI-only transport test for OPOSITE's read-only MCP interface.",
        token_verifier=_StaticTokenVerifier(),
        auth=AuthSettings(
            issuer_url=AnyHttpUrl("https://oposite.example"),
            resource_server_url=AnyHttpUrl(RESOURCE_URL),
            required_scopes=["oposite:tools:read"],
            validate_token_resource=True,
        ),
    )

    # Register the real OPOSITE handlers, not placeholder tools.
    for handler in (
        oposite_mcp.list_oposite_tools,
        oposite_mcp.check_oposite_tool,
        oposite_mcp.get_oposite_connection_status,
        oposite_mcp.preview_oposite_action,
        oposite_mcp.request_oposite_action_approval,
        oposite_mcp.execute_approved_oposite_action,
    ):
        server.tool()(handler)
    oposite_mcp.register_dynamic_tool_catalog(server)

    app = FastAPI()
    app.mount(
        "/mcp",
        server.streamable_http_app(
            streamable_http_path="/",
            transport_security=TransportSecuritySettings(
                allowed_hosts=["oposite.example"],
            ),
        ),
        name="mcp",
    )
    return app, server


class MCPStreamableHTTPClientTests(unittest.IsolatedAsyncioTestCase):
    async def test_real_sdk_client_connects_lists_tools_and_enforces_scope(self):
        app, server = _build_test_app()
        transport = httpx2.ASGITransport(app=app)

        async with server.session_manager.run():
            # Requests without a bearer token must be rejected by the MCP auth layer.
            async with httpx2.AsyncClient(
                transport=transport,
                base_url="https://oposite.example",
            ) as unauthenticated:
                response = await unauthenticated.post(
                    "/mcp/",
                    json={
                        "jsonrpc": "2.0",
                        "id": 1,
                        "method": "initialize",
                        "params": {
                            "protocolVersion": "2025-06-18",
                            "capabilities": {},
                            "clientInfo": {"name": "oposite-ci", "version": "1.0"},
                        },
                    },
                )
                self.assertEqual(response.status_code, 401)

            # Connect using the official MCP SDK client over Streamable HTTP.
            async with httpx2.AsyncClient(
                transport=transport,
                base_url="https://oposite.example",
                headers={"Authorization": "Bearer ci-test-access-token"},
                timeout=httpx2.Timeout(30.0, read=300.0),
            ) as http_client:
                client_transport = streamable_http_client(
                    "https://oposite.example/mcp/",
                    http_client=http_client,
                )
                async with Client(client_transport) as client:
                    listed = await client.list_tools()
                    names = {tool.name for tool in listed.tools}
                    self.assertTrue({
                        "list_oposite_tools",
                        "check_oposite_tool",
                        "get_oposite_connection_status",
                        "preview_oposite_action",
                        "request_oposite_action_approval",
                        "execute_approved_oposite_action",
                    }.issubset(names))
                    self.assertTrue(set(oposite_mcp.DYNAMIC_MCP_TOOL_NAMES).issubset(names))
                    self.assertIn("port_scan", names)
                    self.assertGreaterEqual(len(names), len(oposite_mcp.DYNAMIC_MCP_TOOL_NAMES) + 6)

                    # Typed target tools are approval-request entrypoints, not direct runners.
                    typed_result = await client.call_tool("port_scan", {"target": "example.com"})
                    typed_text = "".join(
                        part.text for part in typed_result.content
                        if hasattr(part, "text")
                    )
                    self.assertIn("permission", typed_text.lower())
                    self.assertNotIn('"ok":true', typed_text.lower())

                    registry_result = await client.call_tool("list_oposite_tools", {})
                    registry_text = "".join(
                        part.text for part in registry_result.content
                        if hasattr(part, "text")
                    )
                    registry_payload = json.loads(registry_text)
                    self.assertEqual(
                        registry_payload["count"],
                        len(oposite_mcp.registry.list_registered()),
                    )
                    self.assertTrue(all(
                        item["runtime_availability"] == "not_checked"
                        for item in registry_payload["tools"]
                    ))

                    status_result = await client.call_tool(
                        "get_oposite_connection_status", {}
                    )
                    status_text = "".join(
                        part.text for part in status_result.content
                        if hasattr(part, "text")
                    )
                    status = json.loads(status_text)
                    self.assertTrue(status["connected"])
                    self.assertEqual(status["client_id"], "ci-test-client")
                    self.assertEqual(status["account_linked"], True)

                    # Read-only permission must not be sufficient to queue actions.
                    approval_result = await client.call_tool(
                        "request_oposite_action_approval",
                        {"text": "scan example.com"},
                    )
                    approval_text = "".join(
                        part.text for part in approval_result.content
                        if hasattr(part, "text")
                    )
                    self.assertIn("permission", approval_text.lower())
                    self.assertNotIn('"ok":true', approval_text.lower())

                    # The test token has read-only scope; execution must be rejected
                    # before the approval store or guarded runner can be touched.
                    execute_result = await client.call_tool(
                        "execute_approved_oposite_action",
                        {"approval_id": "9e5ecfcb-1a5b-4b77-9780-63a7a255f001"},
                    )
                    execute_text = "".join(
                        part.text for part in execute_result.content
                        if hasattr(part, "text")
                    )
                    self.assertIn("execution permission", execute_text.lower())
                    self.assertNotIn('"ok":true', execute_text.lower())


if __name__ == "__main__":
    unittest.main()
