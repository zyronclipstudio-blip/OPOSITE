import json
import unittest

from backend import mcp_server as mcp_module
from engine import registry


class MCPRegistryToolsTests(unittest.TestCase):
    def test_list_reports_authoritative_registry_without_claiming_availability(self):
        payload = json.loads(mcp_module.list_oposite_tools())

        self.assertEqual(payload["count"], len(registry.list_registered()))
        names = {item["name"] for item in payload["tools"]}
        self.assertEqual(names, set(registry.list_registered()))
        self.assertTrue(all(item["runtime_availability"] == "not_checked" for item in payload["tools"]))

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


if __name__ == "__main__":
    unittest.main()
