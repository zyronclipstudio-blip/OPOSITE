"""Regression tests for the local OPOSITE MCP adapter."""
from __future__ import annotations

import unittest
from unittest.mock import patch

from oposite_mcp import server


class McpServerTests(unittest.TestCase):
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
        with patch.object(server.guardian, "check_scope", return_value=False):
            result = server._run_tool("whois_scan", "not-authorized.example")
        self.assertFalse(result["ok"])
        self.assertTrue(result["needs_scope"])

    def test_active_tool_requires_explicit_confirmation(self):
        with (
            patch.object(server.guardian, "check_scope", return_value=True),
            patch.object(server, "_ACTIVE_ALLOWED", True),
        ):
            result = server._run_tool("port_scan", "owned.example")
        self.assertFalse(result["ok"])
        self.assertTrue(result["needs_confirmation"])

    def test_active_execution_is_disabled_without_local_opt_in(self):
        with patch.object(server.guardian, "check_scope", return_value=True), patch.object(server, "_ACTIVE_ALLOWED", False):
            result = server._run_tool("port_scan", "owned.example", True)
        self.assertFalse(result["ok"])
        self.assertTrue(result["needs_opt_in"])

    def test_confirmed_active_tool_runs_registry(self):
        fake_result = type("Result", (), {"ok": True, "findings": ["open"], "error": None})()
        with (
            patch.object(server.guardian, "check_scope", return_value=True),
            patch.object(server.guardian, "record_decision"),
            patch.object(server, "_ACTIVE_ALLOWED", True),
            patch.object(server.registry, "run", return_value=fake_result) as run,
        ):
            result = server._run_tool("port_scan", "owned.example", True)
        self.assertTrue(result["ok"])
        run.assert_called_once_with("port_scan", "owned.example")


if __name__ == "__main__":
    unittest.main()
