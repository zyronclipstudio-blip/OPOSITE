"""Regression tests for OPOSITE's local read-only MCP server."""
from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from engine.kali_catalog import KaliTool
from oposite_mcp import pairing, server


class LocalReadOnlyMCPTests(unittest.TestCase):
    def setUp(self):
        self.tempdir = tempfile.TemporaryDirectory()
        self.store_patch = patch.object(pairing, "STORE_FILE", Path(self.tempdir.name) / "clients.json")
        self.audit_patch = patch.object(pairing, "AUDIT_FILE", Path(self.tempdir.name) / "mcp_audit.log")
        self.store_patch.start()
        self.audit_patch.start()
        code = pairing.issue_code("read-only test client")
        self.token, self.client = pairing.redeem_code(code)
        self.token_patch = patch.object(server, "_CLIENT_TOKEN", self.token)
        self.token_patch.start()

    def tearDown(self):
        self.token_patch.stop()
        self.audit_patch.stop()
        self.store_patch.stop()
        self.tempdir.cleanup()

    def test_exposes_only_status_catalogue_and_scope_tools(self):
        self.assertEqual(
            set(server.mcp._tool_manager._tools),
            {"oposite_environment_status", "oposite_list_kali_packages", "oposite_authorized_scope"},
        )

    def test_environment_status_requires_a_paired_client(self):
        environment = SimpleNamespace(
            supported=True, wsl_available=True, kali_installed=True,
            kali_wsl_version=2, summary="Kali ready", detail="WSL2",
        )
        with patch.object(server, "inspect_environment", return_value=environment):
            payload = server.oposite_environment_status()
        self.assertTrue(payload["ok"])
        self.assertTrue(payload["ready"])
        self.assertEqual(payload["client_id"], self.client["client_id"])
        with patch.object(server, "_CLIENT_TOKEN", "invalid-token"):
            denied = server.oposite_environment_status()
        self.assertFalse(denied["ok"])

    def test_package_listing_uses_local_apt_catalogue_and_filters(self):
        environment = SimpleNamespace(
            supported=True, wsl_available=True, kali_installed=True,
            kali_wsl_version=2, summary="Kali ready", detail="",
        )
        tools = [
            KaliTool("nmap", "Nmap", "Network mapper", "Reconnaissance", "standard", "7.95", "https://nmap.org"),
            KaliTool("sqlmap", "sqlmap", "SQL injection testing tool", "Web", "pro", "1.8", "https://sqlmap.org"),
        ]
        with (
            patch.object(server, "inspect_environment", return_value=environment),
            patch.object(server.KaliPackageCatalog, "discover", return_value=tools),
            patch.object(server.KaliPackageCatalog, "installed_packages", return_value={"nmap"}),
        ):
            payload = server.oposite_list_kali_packages("pro", "sql")
        self.assertTrue(payload["ok"])
        self.assertEqual(payload["count"], 1)
        self.assertEqual(payload["packages"][0]["package"], "sqlmap")
        self.assertFalse(payload["packages"][0]["installed"])
        self.assertFalse(payload["execution_available"])

    def test_package_listing_refuses_when_kali_is_not_ready(self):
        environment = SimpleNamespace(
            supported=True, wsl_available=True, kali_installed=False,
            kali_wsl_version=None, summary="Kali missing", detail="Install Kali",
        )
        with patch.object(server, "inspect_environment", return_value=environment):
            payload = server.oposite_list_kali_packages()
        self.assertFalse(payload["ok"])
        self.assertFalse(payload["ready"])

    def test_mcp_has_no_scanner_or_mutation_tools(self):
        source = Path(server.__file__).read_text(encoding="utf-8")
        for token in ("registry.run(", "issue_approval", "install_args(", "os.system("):
            with self.subTest(token=token):
                self.assertNotIn(token, source)


if __name__ == "__main__":
    unittest.main()
