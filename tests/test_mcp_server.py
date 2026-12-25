import json
import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch

import httpx

from backend import mcp_server as mcp_module
from engine import registry
from parser.dictionary import parse
from backend.workspace_uploads import FILE_WORKSPACE_TOOLS, REPO_FILE_TOOLS, REMOTE_REPO_TOOLS


class MCPRegistryToolsTests(unittest.TestCase):
    def test_list_reports_authoritative_registry_without_claiming_availability(self):
        payload = json.loads(mcp_module.list_oposite_tools())

        self.assertEqual(payload["count"], len(registry.list_registered()))
        names = {item["name"] for item in payload["tools"]}
        self.assertEqual(names, set(registry.list_registered()))
        self.assertTrue(all(item["runtime_availability"] == "not_checked" for item in payload["tools"]))

    def test_local_workspace_tools_are_not_exposed_as_remote_actions(self):
        payload = json.loads(mcp_module.list_oposite_tools())
        by_name = {item["name"]: item for item in payload["tools"]}
        local_tools = {
            name for name in registry.list_registered()
            if registry.is_local_workspace_tool(name)
        }
        self.assertEqual(len(local_tools), 44)
        for name in local_tools:
            with self.subTest(tool=name):
                self.assertEqual(by_name[name]["mcp_exposure"], "local_desktop_only")
                self.assertNotIn(name, mcp_module._mcp_tool_request_specs())

    def test_check_known_tool_returns_registry_metadata(self):
        payload = json.loads(mcp_module.check_oposite_tool("port_scan"))

        self.assertTrue(payload["ok"])
        self.assertTrue(payload["registered"])
        self.assertEqual(payload["name"], "port_scan")
        self.assertEqual(payload["runtime_availability"], "not_checked")

    def test_check_unknown_tool_does_not_fabricate_a_tool(self):
        payload = json.loads(mcp_module.check_oposite_tool("not_a_real_oposite_tool"))

        self.assertFalse(payload["ok"])
        self.assertFalse(payload["registered"])

    def test_connection_status_does_not_claim_anonymous_in_memory_auth(self):
        payload = json.loads(mcp_module.get_oposite_connection_status())

        self.assertFalse(payload["connected"])

    def test_action_preview_never_executes_without_authenticated_request(self):
        payload = json.loads(mcp_module.preview_oposite_action("scan example.com"))

        self.assertFalse(payload["ok"])
        self.assertIn("authenticated", payload["message"])

    def test_action_approval_request_requires_separate_scope_and_authentication(self):
        payload = json.loads(mcp_module.request_oposite_action_approval("scan example.com"))
        self.assertFalse(payload["ok"])
        self.assertIn("permission", payload["message"])

    def test_paused_tool_is_reported_as_paused(self):
        payload = json.loads(mcp_module.check_oposite_tool("phone_scan"))

        self.assertTrue(payload["registered"])
        self.assertTrue(payload["paused"])

    def test_default_credentials_tool_is_also_paused(self):
        payload = json.loads(mcp_module.check_oposite_tool("default_creds_scan"))

        self.assertTrue(payload["registered"])
        self.assertTrue(payload["paused"])


class MCPApprovedExecutionTests(unittest.TestCase):
    APPROVAL_ID = "9e5ecfcb-1a5b-4b77-9780-63a7a255f001"

    def _token(self, scopes):
        return SimpleNamespace(
            token="ci-test-access-token",
            client_id="ci-test-client",
            scopes=scopes,
            expires_at=4102444800,
            resource="https://oposite.example/mcp/",
            subject="00000000-0000-4000-8000-000000000001",
        )

    def _response(self, payload):
        response = Mock()
        response.json.return_value = payload
        response.raise_for_status.return_value = None
        return response

    def _approval_row(self):
        return {
            "approval_id": self.APPROVAL_ID,
            "user_id": "00000000-0000-4000-8000-000000000001",
            "client_id": "ci-test-client",
            "request_text": "check example.com for security headers",
            "tool": "headers_scan",
            "target": "example.com",
            "risk": "passive",
            "status": "approved",
            "expires_at": "2099-01-01T00:00:00+00:00",
            "execution_session_id": "00000000-0000-4000-8000-000000000002",
        }

    def test_execution_requires_separate_execute_scope(self):
        with (
            patch.object(mcp_module, "get_access_token", return_value=self._token(["oposite:tools:read"])),
            patch.object(mcp_module.httpx, "get") as get_approval,
        ):
            payload = json.loads(mcp_module.execute_approved_oposite_action(self.APPROVAL_ID))
        self.assertFalse(payload["ok"])
        self.assertIn("execution permission", payload["message"])
        get_approval.assert_not_called()

    def test_approved_action_claims_once_and_uses_guarded_callback(self):
        approval = self._approval_row()
        callback = Mock(return_value={
            "ok": True,
            "tool": "headers_scan",
            "target": "example.com",
            "findings": [{"title": "Header check", "evidence": "X-Test: ok"}],
        })
        rate_limit_response = Mock()
        rate_limit_response.json.return_value = True
        rate_limit_response.raise_for_status.return_value = None
        with (
            patch.dict("os.environ", {"SUPABASE_URL": "https://db.example", "SUPABASE_SERVICE_ROLE_KEY": "ci-only"}),
            patch.object(mcp_module, "get_access_token", return_value=self._token(["oposite:tools:read", "oposite:actions:execute"])),
            patch.object(mcp_module.httpx, "post", return_value=rate_limit_response),
            patch.object(mcp_module.httpx, "get", return_value=self._response([approval])),
            patch.object(mcp_module.httpx, "patch", side_effect=[
                self._response([{**approval, "status": "executing"}]),
                self._response([{**approval, "status": "completed"}]),
            ]) as patch_approval,
        ):
            mcp_module.configure_execution_handler(callback)
            try:
                payload = json.loads(mcp_module.execute_approved_oposite_action(self.APPROVAL_ID))
            finally:
                mcp_module.configure_execution_handler(None)

        self.assertTrue(payload["ok"], payload)
        self.assertEqual(payload["status"], "completed")
        self.assertTrue(payload["tool_output_is_untrusted"])
        self.assertEqual(payload["result"]["tool"], "headers_scan")
        callback.assert_called_once_with(approval)
        self.assertEqual(patch_approval.call_count, 2)

    def test_unavailable_or_foreign_approval_never_reaches_runner(self):
        callback = Mock()
        rate_limit_response = Mock()
        rate_limit_response.json.return_value = True
        rate_limit_response.raise_for_status.return_value = None
        with (
            patch.dict("os.environ", {"SUPABASE_URL": "https://db.example", "SUPABASE_SERVICE_ROLE_KEY": "ci-only"}),
            patch.object(mcp_module, "get_access_token", return_value=self._token(["oposite:actions:execute"])),
            patch.object(mcp_module.httpx, "post", return_value=rate_limit_response),
            patch.object(mcp_module.httpx, "get", return_value=self._response([])),
            patch.object(mcp_module.httpx, "patch") as patch_approval,
        ):
            mcp_module.configure_execution_handler(callback)
            try:
                payload = json.loads(mcp_module.execute_approved_oposite_action(self.APPROVAL_ID))
            finally:
                mcp_module.configure_execution_handler(None)
        self.assertFalse(payload["ok"])
        callback.assert_not_called()
        patch_approval.assert_not_called()

    def test_untrusted_output_redacts_common_credentials(self):
        value = mcp_module._safe_untrusted_value({
            "evidence": "password=hunter2 Bearer abc.def.ghi api_key=secret-value access_token=tok123 client_secret=oauth-secret https://user:pass@example.com/path",
            "password": "dict-password",
            "api_key": "dict-api-key",
            "access_token": "dict-access-token",
            "nested": {"client_secret": "nested-secret", "safe_label": "visible"},
        })
        self.assertNotIn("hunter2", value["evidence"])
        self.assertNotIn("abc.def.ghi", value["evidence"])
        self.assertNotIn("secret-value", value["evidence"])
        self.assertNotIn("tok123", value["evidence"])
        self.assertNotIn("oauth-secret", value["evidence"])
        self.assertNotIn("user:pass", value["evidence"])
        self.assertEqual(value["password"], "[REDACTED]")
        self.assertEqual(value["api_key"], "[REDACTED]")
        self.assertEqual(value["access_token"], "[REDACTED]")
        self.assertEqual(value["nested"]["client_secret"], "[REDACTED]")
        self.assertEqual(value["nested"]["safe_label"], "visible")


    def test_dynamic_catalog_exposes_parser_verified_typed_approval_tools(self):
        specs = mcp_module._mcp_tool_request_specs()
        expected = (
            set(registry.list_registered())
            - set(FILE_WORKSPACE_TOOLS)
            - (set(REPO_FILE_TOOLS) - set(REMOTE_REPO_TOOLS))
            - {name for name in registry.list_registered() if registry.is_local_workspace_tool(name)}
            - {"phone_scan", "default_creds_scan"}
        )
        self.assertEqual(set(specs), expected)
        self.assertGreater(len(specs), 80)
        for tool_name, topic in specs.items():
            with self.subTest(tool=tool_name):
                intent = parse(f"check oposite-mcp-test.example for {topic}")
                self.assertIsNotNone(intent)
                self.assertEqual(intent.tool, tool_name)
                self.assertEqual(intent.target, "oposite-mcp-test.example")

    def test_dynamic_tool_requester_never_runs_tool_without_approval(self):
        requester = mcp_module._make_mcp_tool_requester("port_scan", "port")
        with (
            patch.object(mcp_module, "get_access_token", return_value=self._token(["oposite:tools:read"])),
            patch.object(mcp_module, "request_oposite_action_approval", return_value='{"ok":false,"message":"permission denied"}') as approval,
            patch.object(registry, "run") as run_tool,
        ):
            result = json.loads(requester("example.com"))
        self.assertFalse(result["ok"])
        approval.assert_called_once()
        run_tool.assert_not_called()


if __name__ == "__main__":
    unittest.main()
