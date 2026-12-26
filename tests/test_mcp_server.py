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
        self.assertEqual(len(local_tools), 55)
        for name in local_tools:
            with self.subTest(tool=name):
                self.assertEqual(by_name[name]["mcp_exposure"], "local_desktop_only")
                self.assertNotIn(name, mcp_module.DYNAMIC_MCP_TOOL_NAMES)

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
        self.assertTrue(payload["remote_execution_disabled"])

    def test_android_device_tool_is_local_and_not_paused(self):
        payload = json.loads(mcp_module.check_oposite_tool("phone_scan"))

        self.assertTrue(payload["registered"])
        self.assertFalse(payload["paused"])

    def test_default_credentials_tool_is_also_paused(self):
        payload = json.loads(mcp_module.check_oposite_tool("default_creds_scan"))

        self.assertTrue(payload["registered"])
        self.assertTrue(payload["paused"])


class MCPApprovedExecutionTests(unittest.TestCase):
    def test_remote_action_approval_and_execution_are_disabled(self):
        request = json.loads(mcp_module.request_oposite_action_approval("scan example.com"))
        execute = json.loads(mcp_module.execute_approved_oposite_action("not-a-real-id"))
        self.assertTrue(request["remote_execution_disabled"])
        self.assertTrue(execute["remote_execution_disabled"])
        self.assertFalse(execute["executed"])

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

    def test_remote_dynamic_catalog_is_empty(self):
        self.assertEqual(mcp_module.DYNAMIC_MCP_TOOL_NAMES, ())


if __name__ == "__main__":
    unittest.main()
