"""Offline command-contract tests for the Windows SQLRecon tool family.

The executable boundary is mocked because SQLRecon requires a Windows host
and an explicitly authorized SQL Server/AD environment.
"""

import unittest
from types import SimpleNamespace
from unittest.mock import patch

from engine import registry
from engine.adapters import sqlrecon_adapter


class SQLReconAdapterTests(unittest.TestCase):
    OPERATIONS = {
        "mssql_info_scan": ("scan_info", ["/e:Info", "/h:sql.example.test"]),
        "mssql_linked_servers_scan": (
            "scan_links", ["/a:WinToken", "/h:sql.example.test", "/m:Links"]
        ),
        "mssql_impersonation_enum_scan": (
            "scan_impersonation", ["/a:WinToken", "/h:sql.example.test", "/m:Impersonate"]
        ),
        "mssql_databases_scan": (
            "scan_databases", ["/a:WinToken", "/h:sql.example.test", "/m:Databases"]
        ),
        "mssql_users_scan": (
            "scan_users", ["/a:WinToken", "/h:sql.example.test", "/m:Users"]
        ),
        "mssql_audit_status_scan": (
            "scan_audit_status", ["/a:WinToken", "/h:sql.example.test", "/m:AuditStatus"]
        ),
        "mssql_rpc_status_scan": (
            "scan_rpc_status", ["/a:WinToken", "/h:sql.example.test", "/m:CheckRpc"]
        ),
        "mssql_whoami_scan": (
            "scan_whoami", ["/a:WinToken", "/h:sql.example.test", "/m:Whoami"]
        ),
        "mssql_spn_enum_scan": ("scan_spns", ["/e:SqlSpns", "/d:example.test"]),
    }

    def test_all_nine_registered_tools_route_to_expected_read_only_modules(self):
        self.assertEqual(len(self.OPERATIONS), 9)
        for tool, (method_name, arguments) in self.OPERATIONS.items():
            with self.subTest(tool=tool):
                method = getattr(sqlrecon_adapter, method_name)
                self.assertIs(registry._REGISTRY[tool], method)
                target = "example.test" if tool == "mssql_spn_enum_scan" else "sql.example.test"
                with (
                    patch.object(sqlrecon_adapter, "check_binary", return_value=True),
                    patch.object(
                        sqlrecon_adapter,
                        "run",
                        return_value=SimpleNamespace(
                            returncode=0, stdout="read-only fixture result\\n", stderr=""
                        ),
                    ) as run,
                ):
                    result = method(target)
                run.assert_called_once_with(["SQLRecon.exe", *arguments], timeout=120)
                self.assertTrue(result.ok)
                self.assertEqual(result.target, target)
                self.assertEqual(result.findings, ["read-only fixture result"])

    def test_urls_host_lists_and_command_injection_strings_are_rejected(self):
        for target in (
            "https://sql.example.test",
            "sql.example.test,other.example.test",
            "sql.example.test;whoami",
            "../sql.example.test",
            "-h:attacker.example.test",
        ):
            with self.subTest(target=target):
                with (
                    patch.object(sqlrecon_adapter, "check_binary") as check,
                    patch.object(sqlrecon_adapter, "run") as run,
                ):
                    result = sqlrecon_adapter.scan_info(target)
                self.assertFalse(result.ok)
                self.assertIn("hostname or IP address", result.error)
                check.assert_not_called()
                run.assert_not_called()

    def test_missing_windows_binary_fails_with_install_guidance(self):
        with (
            patch.object(sqlrecon_adapter, "check_binary", return_value=False),
            patch.object(sqlrecon_adapter, "run") as run,
        ):
            result = sqlrecon_adapter.scan_databases("sql.example.test")
        self.assertFalse(result.ok)
        self.assertIn("official Windows release", result.error)
        run.assert_not_called()

    def test_spn_scan_requires_a_fully_qualified_domain(self):
        with (
            patch.object(sqlrecon_adapter, "check_binary") as check,
            patch.object(sqlrecon_adapter, "run") as run,
        ):
            result = sqlrecon_adapter.scan_spns("EXAMPLE")
        self.assertFalse(result.ok)
        self.assertIn("fully qualified Active Directory domain", result.error)
        check.assert_not_called()
        run.assert_not_called()


if __name__ == "__main__":
    unittest.main()
