"""Regression tests for the authenticated local OPOSITE MCP adapter."""
from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from oposite_mcp import pairing, server


class McpServerTests(unittest.TestCase):
    def setUp(self):
        self.tempdir = tempfile.TemporaryDirectory()
        self.store_patch = patch.object(pairing, "STORE_FILE", Path(self.tempdir.name) / "clients.json")
        self.audit_patch = patch.object(pairing, "AUDIT_FILE", Path(self.tempdir.name) / "mcp_audit.log")
        self.store_patch.start()
        self.audit_patch.start()
        code = pairing.issue_code("test client")
        self.token, self.client = pairing.redeem_code(code)
        self.token_patch = patch.object(server, "_CLIENT_TOKEN", self.token)
        self.token_patch.start()

    def tearDown(self):
        self.token_patch.stop()
        self.audit_patch.stop()
        self.store_patch.stop()
        self.tempdir.cleanup()

    def test_registers_every_desktop_registry_tool(self):
        registered = {f"oposite_{name}" for name in server.registry._REGISTRY}
        actual = set(server.mcp._tool_manager._tools)
        self.assertTrue(registered.issubset(actual))

    def test_health_reports_every_registered_tool_without_running_it(self):
        with patch.object(server.registry, "run") as run:
            health = server.oposite_tool_health()
        self.assertEqual(health["registered_tools"], len(server.registry._REGISTRY))
        self.assertEqual(health["checked_tools"], len(server.registry._REGISTRY))
        run.assert_not_called()

    def test_rejects_targets_outside_guardian_scope(self):
        with (
            patch.object(server.theme, "get_unlocked_tiers", return_value=["standard", "pro"]),
            patch.object(server.guardian, "check_scope", return_value=False),
        ):
            result = server._run_tool("whois_scan", "not-authorized.example", client_token=self.token)
        self.assertFalse(result["ok"])
        self.assertTrue(result["needs_scope"])

    def test_active_tool_requires_real_windows_confirmation(self):
        with (
            patch.object(server.guardian, "check_scope", return_value=True),
            patch.object(server, "_request_human_approval", return_value=False) as approval,
            patch.object(server.registry, "run") as run,
        ):
            result = server._run_tool("port_scan", "owned.example", client_token=self.token)
        self.assertFalse(result["ok"])
        self.assertTrue(result["needs_confirmation"])
        approval.assert_called_once_with("port_scan", "owned.example", "active")
        run.assert_not_called()

    def test_locked_pro_tool_cannot_execute_through_mcp(self):
        with (
            patch.object(server.theme, "get_unlocked_tiers", return_value=["standard"]),
            patch.object(server.registry, "run") as run,
        ):
            result = server._run_tool("whois_scan", "owned.example", client_token=self.token)
        self.assertFalse(result["ok"])
        self.assertTrue(result["needs_tier"])
        self.assertEqual(result["tier"], "pro")
        run.assert_not_called()

    def test_locked_pro_max_tool_cannot_execute_through_mcp(self):
        with (
            patch.object(server.theme, "get_unlocked_tiers", return_value=["standard"]),
            patch.object(server.registry, "run") as run,
        ):
            result = server._run_tool("cloud_scan", "owned.example", client_token=self.token)
        self.assertFalse(result["ok"])
        self.assertTrue(result["needs_tier"])
        self.assertEqual(result["tier"], "pro_max")
        run.assert_not_called()

    def test_unlocked_pro_tool_can_reach_guardian_gate(self):
        with (
            patch.object(server.theme, "get_unlocked_tiers", return_value=["standard", "pro"]),
            patch.object(server.guardian, "check_scope", return_value=False),
        ):
            result = server._run_tool("whois_scan", "owned.example", client_token=self.token)
        self.assertFalse(result["ok"])
        self.assertTrue(result["needs_scope"])
        self.assertNotIn("needs_tier", result)

    def test_health_marks_locked_paid_tools_unavailable(self):
        with patch.object(server.theme, "get_unlocked_tiers", return_value=["standard"]):
            health = server.oposite_tool_health()
        by_name = {item["tool"]: item for item in health["tools"]}
        self.assertEqual(by_name["whois_scan"]["status"], "locked")
        self.assertFalse(by_name["whois_scan"]["tier_unlocked"])
        self.assertFalse(by_name["whois_scan"]["authorized_for_client"])

    def test_active_tool_without_windows_desktop_fails_closed(self):
        with (
            patch.object(server.os, "name", "posix"),
            patch.object(server.guardian, "check_scope", return_value=True),
            patch.object(server.registry, "run") as run,
        ):
            result = server._run_tool("port_scan", "owned.example", client_token=self.token)
        self.assertFalse(result["ok"])
        self.assertTrue(result["needs_confirmation"])
        run.assert_not_called()

    def test_confirmed_active_tool_runs_registry(self):
        fake_result = type("Result", (), {"ok": True, "findings": ["open"], "error": None})()
        with (
            patch.object(server.guardian, "check_scope", return_value=True),
            patch.object(server.guardian, "record_decision"),
            patch.object(server, "_request_human_approval", return_value=True) as approval,
            patch.object(server.registry, "run", return_value=fake_result) as run,
        ):
            result = server._run_tool("port_scan", "owned.example", self.token)
        self.assertTrue(result["ok"])
        self.assertEqual(result["client_id"], self.client["client_id"])
        run.assert_called_once_with("port_scan", "owned.example")
        approval.assert_called_once_with("port_scan", "owned.example", "active")
        audit_text = pairing.AUDIT_FILE.read_text(encoding="utf-8")
        self.assertIn(self.client["client_id"], audit_text)
        self.assertIn("tool_dispatched", audit_text)
        self.assertNotIn("owned.example", audit_text)

    def test_unpaired_client_cannot_execute_tool(self):
        with patch.object(server.registry, "run") as run:
            result = server._run_tool("whois_scan", "owned.example", client_token="wrong-token")
        self.assertFalse(result["ok"])
        run.assert_not_called()

    def test_client_tool_permissions_are_enforced(self):
        code = pairing.issue_code("restricted client")
        restricted_token, restricted = pairing.redeem_code(code, "whois_scan")
        denied = server._run_tool("port_scan", "owned.example", client_token=restricted_token)
        self.assertFalse(denied["ok"])
        self.assertIn("not authorized", denied["error"])
        with (
            patch.object(server.theme, "get_unlocked_tiers", return_value=["standard", "pro"]),
            patch.object(server.guardian, "check_scope", return_value=False),
        ):
            allowed = server._run_tool("whois_scan", "owned.example", client_token=restricted_token)
        self.assertTrue(allowed["needs_scope"])
        self.assertEqual(restricted["allowed_tools"], ["whois_scan"])


if __name__ == "__main__":
    unittest.main()
