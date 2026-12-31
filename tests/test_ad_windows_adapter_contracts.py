"""Offline command-contract tests for local Active Directory and Windows tools.

All subprocess calls are mocked. No domain controller, Windows host, or
third-party system is contacted by this test module.
"""

import os
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from engine import registry
from engine.adapters import (
    ad_delegation_adapter,
    bloodhound_adapter,
    bloodyad_adapter,
    certipy_adapter,
    getuserspns_adapter,
    ldapdomaindump_adapter,
    secretsdump_adapter,
    sharphound_adapter,
    snaffler_adapter,
    winpeas_adapter,
)
from engine.adapters.base import LOCAL_ONLY_BINARIES


class CredentialedDirectoryAdapterTests(unittest.TestCase):
    def test_bloodhound_requires_explicit_credentials_and_collects_to_temp_directory(self):
        with (
            patch.object(bloodhound_adapter, "check_binary", return_value=True),
            patch.object(
                bloodhound_adapter, "run",
                return_value=SimpleNamespace(
                    returncode=0, stdout="fixture collection complete", stderr=""
                ),
            ) as run,
        ):
            result = bloodhound_adapter.scan("auditor:fixture-password@corp.example.com")

        command = run.call_args.args[0]
        self.assertEqual(command[:9], [
            "bloodhound-python", "-u", "auditor", "-p", "fixture-password",
            "-d", "corp.example.com", "-c", "All",
        ])
        self.assertEqual(run.call_args.kwargs["timeout"], 180)
        self.assertTrue(result.ok)
        self.assertEqual(result.target, "corp.example.com")
        self.assertIn("No data files were produced", result.findings[0])
        self.assertIn("bloodhound-python", LOCAL_ONLY_BINARIES)
        self.assertIs(registry._REGISTRY["ad_map_scan"], bloodhound_adapter.scan)

    def test_bloodhound_rejects_malformed_credentials_before_process_access(self):
        with (
            patch.object(bloodhound_adapter, "check_binary", return_value=True),
            patch.object(bloodhound_adapter, "run") as run,
        ):
            result = bloodhound_adapter.scan("corp.example.com")

        self.assertFalse(result.ok)
        self.assertIn("username:password@domain", result.error)
        run.assert_not_called()

    def test_ldapdomaindump_uses_list_arguments_and_rejects_missing_credentials(self):
        with (
            patch.object(ldapdomaindump_adapter, "check_binary", return_value=True),
            patch.object(
                ldapdomaindump_adapter, "run",
                return_value=SimpleNamespace(
                    returncode=0, stdout="Users dumped: 4", stderr=""
                ),
            ) as run,
        ):
            result = ldapdomaindump_adapter.scan(
                "auditor:fixture-password@dc01.example.internal"
            )

        run.assert_called_once_with(
            [
                "ldapdomaindump", "-u", "auditor", "-p", "fixture-password",
                "dc01.example.internal",
            ],
            timeout=90,
        )
        self.assertTrue(result.ok)
        self.assertEqual(result.target, "dc01.example.internal")
        self.assertIn("ldapdomaindump", LOCAL_ONLY_BINARIES)
        self.assertIs(registry._REGISTRY["ldap_dump_scan"], ldapdomaindump_adapter.scan)

        with patch.object(ldapdomaindump_adapter, "run") as rejected_run:
            rejected = ldapdomaindump_adapter.scan("dc01.example.internal")
        self.assertFalse(rejected.ok)
        rejected_run.assert_not_called()

    def test_secretsdump_only_extracts_hash_format_lines(self):
        output = (
            "Impacket fixture output\n"
            "Administrator:500:aaaabbbb:ccccdddd:::\n"
            "completed\n"
        )
        with (
            patch.object(secretsdump_adapter, "check_binary", return_value=True),
            patch.object(
                secretsdump_adapter, "run",
                return_value=SimpleNamespace(returncode=0, stdout=output, stderr=""),
            ) as run,
        ):
            result = secretsdump_adapter.scan(
                "auditor:fixture-password@192.0.2.10"
            )

        run.assert_called_once_with(
            ["secretsdump.py", "auditor:fixture-password@192.0.2.10"],
            timeout=90,
        )
        self.assertTrue(result.ok)
        self.assertEqual(len(result.findings), 1)
        self.assertIn("Administrator:500", result.findings[0])
        self.assertIn("secretsdump.py", LOCAL_ONLY_BINARIES)
        self.assertIs(registry._REGISTRY["secrets_dump_scan"], secretsdump_adapter.scan)

    def test_getuserspns_requests_only_the_explicit_authorized_domain(self):
        ticket_hash = "$krb5tgs$23$*svc_fixture$CORP.EXAMPLE.COM$fixture"
        with (
            patch.object(getuserspns_adapter, "check_binary", return_value=True),
            patch.object(
                getuserspns_adapter, "run",
                return_value=SimpleNamespace(
                    returncode=0, stdout=f"service ticket\n{ticket_hash}\n", stderr=""
                ),
            ) as run,
        ):
            result = getuserspns_adapter.scan(
                "auditor:fixture-password@corp.example.com"
            )

        run.assert_called_once_with(
            [
                "GetUserSPNs.py",
                "corp.example.com/auditor:fixture-password",
                "-request",
            ],
            timeout=90,
        )
        self.assertTrue(result.ok)
        self.assertEqual(result.findings, [ticket_hash])
        self.assertIn("GetUserSPNs.py", LOCAL_ONLY_BINARIES)
        self.assertIs(registry._REGISTRY["kerberoast_scan"], getuserspns_adapter.scan)


class KerberosAndWindowsAdapterTests(unittest.TestCase):
    def test_certipy_requires_existing_kerberos_cache_and_uses_read_only_find(self):
        with (
            patch.dict(os.environ, {"KRB5CCNAME": "FILE:/tmp/oposite-fixture.ccache"}),
            patch.object(certipy_adapter, "check_binary", return_value=True),
            patch.object(
                certipy_adapter, "run",
                return_value=SimpleNamespace(
                    returncode=0, stdout="Certificate template audit complete", stderr=""
                ),
            ) as run,
        ):
            result = certipy_adapter.scan("dc01.example.internal")

        run.assert_called_once_with(
            [
                "certipy", "find", "-target", "dc01.example.internal", "-k",
                "-no-pass", "-dc-only", "-enabled", "-vulnerable", "-stdout",
            ],
            timeout=180,
        )
        self.assertTrue(result.ok)
        self.assertIs(registry._REGISTRY["adcs_scan"], certipy_adapter.scan)
        self.assertIn("certipy", LOCAL_ONLY_BINARIES)

    def test_certipy_rejects_invalid_hostname_and_missing_ticket(self):
        with (
            patch.dict(os.environ, {}, clear=True),
            patch.object(certipy_adapter, "check_binary") as check,
            patch.object(certipy_adapter, "run") as run,
        ):
            invalid = certipy_adapter.scan("not a hostname")
            no_ticket = certipy_adapter.scan("dc01.example.internal")

        self.assertFalse(invalid.ok)
        self.assertFalse(no_ticket.ok)
        self.assertIn("fully qualified", invalid.error)
        self.assertIn("KRB5CCNAME", no_ticket.error)
        check.assert_not_called()
        run.assert_not_called()

    def test_bloodyad_read_only_operations_route_to_expected_commands(self):
        expected = {
            "writable": (bloodyad_adapter.scan_writable, "ad_writable_scan"),
            "trusts": (bloodyad_adapter.scan_trusts, "ad_trusts_scan"),
        }
        for operation, (adapter, tool_name) in expected.items():
            with self.subTest(operation=operation):
                with (
                    patch.dict(os.environ, {"KRB5CCNAME": "FILE:/tmp/oposite-fixture.ccache"}),
                    patch.object(bloodyad_adapter, "check_binary", return_value=True),
                    patch.object(
                        bloodyad_adapter, "run",
                        return_value=SimpleNamespace(
                            returncode=0, stdout=f"{operation} fixture result", stderr=""
                        ),
                    ) as run,
                ):
                    result = adapter("dc01.example.internal")

                run.assert_called_once_with(
                    [
                        "bloodyAD", "-k", "--json", "--host",
                        "dc01.example.internal", "get", operation,
                    ],
                    timeout=180,
                )
                self.assertTrue(result.ok)
                self.assertEqual(registry._REGISTRY[tool_name], adapter)
        self.assertIn("bloodyAD", LOCAL_ONLY_BINARIES)

    def test_ad_delegation_uses_existing_ticket_and_rejects_missing_ticket(self):
        with (
            patch.dict(os.environ, {"KRB5CCNAME": "FILE:/tmp/oposite-fixture.ccache"}),
            patch.object(ad_delegation_adapter, "check_binary", return_value=True),
            patch.object(
                ad_delegation_adapter, "run",
                return_value=SimpleNamespace(
                    returncode=0, stdout="No delegation configured", stderr=""
                ),
            ) as run,
        ):
            result = ad_delegation_adapter.scan("corp.example.internal")

        run.assert_called_once_with(
            [
                "findDelegation.py", "corp.example.internal/", "-k",
                "-no-pass", "-target-domain", "corp.example.internal",
            ],
            timeout=180,
        )
        self.assertTrue(result.ok)
        self.assertIs(registry._REGISTRY["ad_delegation_scan"], ad_delegation_adapter.scan)
        self.assertIn("findDelegation.py", LOCAL_ONLY_BINARIES)

        with (
            patch.dict(os.environ, {}, clear=True),
            patch.object(ad_delegation_adapter, "check_binary") as check,
            patch.object(ad_delegation_adapter, "run") as rejected_run,
        ):
            rejected = ad_delegation_adapter.scan("corp.example.internal")
        self.assertFalse(rejected.ok)
        self.assertIn("KRB5CCNAME", rejected.error)
        check.assert_not_called()
        rejected_run.assert_not_called()

    def test_sharphound_requires_a_valid_domain_and_creates_expected_archive(self):
        with tempfile.TemporaryDirectory() as home:
            def fake_run(command, timeout):
                output_dir = command[command.index("--outputdirectory") + 1]
                archive_name = command[command.index("--zipfilename") + 1]
                os.makedirs(output_dir, exist_ok=True)
                Path(output_dir, archive_name).write_bytes(b"fixture archive")
                return SimpleNamespace(
                    returncode=0, stdout="DC-only collection complete", stderr=""
                )

            with (
                patch.object(sharphound_adapter.os.path, "expanduser", return_value=home),
                patch.object(sharphound_adapter, "check_binary", return_value=True),
                patch.object(sharphound_adapter, "run", side_effect=fake_run) as run,
            ):
                result = sharphound_adapter.scan("corp.example.internal")

            command = run.call_args.args[0]
            self.assertEqual(command[:5], [
                "SharpHound.exe", "-c", "DCOnly", "-d", "corp.example.internal",
            ])
            self.assertIn("--stealth", command)
            self.assertTrue(result.ok)
            self.assertTrue(any("Collection archive saved locally" in item for item in result.findings))

        self.assertIs(registry._REGISTRY["ad_bloodhound_collect_scan"], sharphound_adapter.scan)
        self.assertIn("SharpHound.exe", LOCAL_ONLY_BINARIES)

    def test_winpeas_uses_only_bounded_system_and_user_checks(self):
        with (
            patch.object(winpeas_adapter, "check_binary", return_value=True),
            patch.object(
                winpeas_adapter, "run",
                return_value=SimpleNamespace(
                    returncode=0, stdout="System information fixture\nUser information fixture",
                    stderr="",
                ),
            ) as run,
        ):
            result = winpeas_adapter.scan()

        run.assert_called_once_with(
            ["winPEASany_ofs.exe", "systeminfo", "userinfo"],
            timeout=180,
        )
        self.assertTrue(result.ok)
        self.assertEqual(result.target, "This PC")
        self.assertIs(registry._REGISTRY["winpeas_local_enum_scan"], winpeas_adapter.scan)
        self.assertIn("winPEASany_ofs.exe", LOCAL_ONLY_BINARIES)

    def test_snaffler_is_limited_to_one_host_and_does_not_copy_files(self):
        with (
            patch.object(snaffler_adapter, "check_binary", return_value=True),
            patch.object(
                snaffler_adapter, "run",
                return_value=SimpleNamespace(
                    returncode=0, stdout="Share audit fixture result", stderr=""
                ),
            ) as run,
        ):
            result = snaffler_adapter.scan("files01.example.internal")

        run.assert_called_once_with(
            [
                "Snaffler.exe", "-n", "files01.example.internal", "-s",
                "-v", "data", "-x", "8",
            ],
            timeout=300,
        )
        self.assertTrue(result.ok)
        self.assertIs(registry._REGISTRY["snaffler_share_hunt_scan"], snaffler_adapter.scan)
        self.assertIn("Snaffler.exe", LOCAL_ONLY_BINARIES)

        with (
            patch.object(snaffler_adapter, "check_binary") as check,
            patch.object(snaffler_adapter, "run") as rejected_run,
        ):
            invalid = snaffler_adapter.scan("not a host")
        self.assertFalse(invalid.ok)
        check.assert_not_called()
        rejected_run.assert_not_called()


if __name__ == "__main__":
    unittest.main()
