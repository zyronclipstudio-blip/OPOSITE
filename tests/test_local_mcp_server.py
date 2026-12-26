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
        with patch.object(server.guardian, "check_scope", return_value=False):
            result = server._run_tool("whois_scan", "not-authorized.example", client_token=self.token)
        self.assertFalse(result["ok"])
        self.assertTrue(result["needs_scope"])

    def test_active_tool_requires_one_time_local_approval_token(self):
        with (
            patch.object(server.guardian, "check_scope", return_value=True),
            patch.object(server, "_ACTIVE_ALLOWED", True),
        ):
            result = server._run_tool("port_scan", "owned.example", client_token=self.token)
        self.assertFalse(result["ok"])
        self.assertTrue(result["needs_confirmation"])

    def test_active_execution_is_disabled_without_local_opt_in(self):
        with patch.object(server.guardian, "check_scope", return_value=True), patch.object(server, "_ACTIVE_ALLOWED", False):
            approval = pairing.issue_approval(self.client["client_id"], "port_scan", "owned.example")
            result = server._run_tool(
                "port_scan", "owned.example", approval_token=approval, client_token=self.token
            )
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
            approval = pairing.issue_approval(self.client["client_id"], "port_scan", "owned.example")
            result = server._run_tool(
                "port_scan", "owned.example", approval_token=approval, client_token=self.token
            )
        self.assertTrue(result["ok"])
        self.assertEqual(result["client_id"], self.client["client_id"])
        run.assert_called_once_with("port_scan", "owned.example")
        audit_text = pairing.AUDIT_FILE.read_text(encoding="utf-8")
        self.assertIn(self.client["client_id"], audit_text)
        self.assertIn("tool_dispatched", audit_text)
        self.assertNotIn("owned.example", audit_text)

    def test_local_workspace_tool_uses_local_path_without_domain_scope(self):
        fake_result = type("Result", (), {"ok": True, "findings": ["clean"], "error": None})()
        local_path = str(Path(self.tempdir.name) / "project")
        Path(local_path).mkdir()
        with (
            patch.object(server.guardian, "check_scope") as check_scope,
            patch.object(server.guardian, "record_decision"),
            patch.object(server, "_ACTIVE_ALLOWED", True),
            patch.object(server.registry, "run", return_value=fake_result) as run,
        ):
            approval = pairing.issue_approval(self.client["client_id"], "sbom_scan", local_path)
            check_scope.reset_mock()
            result = server._run_tool(
                "sbom_scan", local_path, approval_token=approval, client_token=self.token
            )
        self.assertTrue(result["ok"], result)
        check_scope.assert_not_called()
        run.assert_called_once_with("sbom_scan", local_path)

    def test_local_workspace_tool_still_requires_one_time_approval(self):
        local_path = str(Path(self.tempdir.name) / "project")
        Path(local_path).mkdir()
        with (
            patch.object(server.guardian, "check_scope") as check_scope,
            patch.object(server, "_ACTIVE_ALLOWED", True),
        ):
            result = server._run_tool("sbom_scan", local_path, client_token=self.token)
        self.assertFalse(result["ok"])
        self.assertTrue(result["needs_confirmation"])
        check_scope.assert_not_called()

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
        with patch.object(server.guardian, "check_scope", return_value=False):
            allowed = server._run_tool("whois_scan", "owned.example", client_token=restricted_token)
        self.assertTrue(allowed["needs_scope"])
        self.assertEqual(restricted["allowed_tools"], ["whois_scan"])


if __name__ == "__main__":
    unittest.main()
