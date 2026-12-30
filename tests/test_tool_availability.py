"""Safety checks for local-only and repository-backed tools."""

import unittest
from unittest import mock

from engine.adapters.base import LOCAL_ONLY_BINARIES, _service_url_for_binary
from backend.workspace_uploads import REPO_FILE_TOOLS, REMOTE_REPO_TOOLS
from tools_service.check_image_inventory import classify_inventory


class ToolAvailabilityTests(unittest.TestCase):
    def test_user_credentials_and_machine_resources_never_route_to_cloud_workers(self):
        expected = {
            "cloudsplaining",
            "kube-bench",
            "ldapdomaindump",
            "secretsdump.py",
            "bloodhound-python",
            "GetUserSPNs.py",
            "docker-bench-security.sh",
            "prowler",
            "scout",
            "changeme",
            "Crassus.exe",
            "openhound",
        }
        self.assertTrue(expected.issubset(LOCAL_ONLY_BINARIES))
        for binary in expected:
            with self.subTest(binary=binary):
                self.assertEqual(_service_url_for_binary(binary), "")

    def test_local_only_tool_is_available_when_installed_on_this_machine(self):
        from engine.adapters import base as adapter_base
        with mock.patch.object(adapter_base.shutil, "which", return_value="/usr/bin/prowler"), \
             unittest.mock.patch.object(adapter_base, "_resolved_commands", return_value={}):
            self.assertTrue(adapter_base.check_binary("prowler"))

    def test_desktop_local_only_mode_never_routes_or_checks_remote_workers(self):
        from engine.adapters import base as adapter_base
        sentinel = object()
        with (
            unittest.mock.patch.object(adapter_base, "_LOCAL_ONLY_MODE", True),
            unittest.mock.patch.object(adapter_base.shutil, "which", return_value=None),
            unittest.mock.patch.object(adapter_base, "_resolved_commands", return_value={}),
            unittest.mock.patch.object(adapter_base, "_remote_binary_available") as remote_check,
            unittest.mock.patch.object(adapter_base, "_run_remote") as remote_run,
            unittest.mock.patch.object(adapter_base.subprocess, "run", return_value=sentinel) as local_run,
        ):
            self.assertEqual(adapter_base._service_url_for_binary("nmap"), "")
            self.assertFalse(adapter_base.check_binary("nmap"))
            self.assertFalse(adapter_base.check_binary("httpx"))
            result = adapter_base.run(["nmap", "-sV", "owned.example"])
            probe_result = adapter_base.run(["httpx", "-version"])

        self.assertIs(result, sentinel)
        self.assertIs(probe_result, sentinel)
        remote_check.assert_not_called()
        remote_run.assert_not_called()
        self.assertEqual(local_run.call_count, 2)
        local_run.assert_any_call(
            ["nmap", "-sV", "owned.example"],
            capture_output=True,
            text=True,
            timeout=120,
            input=None,
        )
        local_run.assert_any_call(
            ["httpx", "-version"],
            capture_output=True,
            text=True,
            timeout=120,
            input=None,
        )

    def test_missing_executable_returns_actionable_error_instead_of_raising(self):
        from engine.adapters import base as adapter_base

        with (
            unittest.mock.patch.object(adapter_base, "_LOCAL_ONLY_MODE", True),
            unittest.mock.patch.object(adapter_base.shutil, "which", return_value=None),
            unittest.mock.patch.object(adapter_base, "_resolved_commands", return_value={}),
            unittest.mock.patch.object(
                adapter_base.subprocess, "run", side_effect=FileNotFoundError("missing")
            ),
        ):
            result = adapter_base.run(["missing-security-tool", "--version"])

        self.assertEqual(result.returncode, 127)
        self.assertIn("missing-security-tool", result.stderr)
        self.assertIn("Install or repair", result.stderr)

    def test_only_trufflehog_accepts_a_remote_repository_url(self):
        self.assertEqual(REPO_FILE_TOOLS, {"secret_scan", "verified_secret_scan"})
        self.assertEqual(REMOTE_REPO_TOOLS, {"verified_secret_scan"})

    def test_cloud_inventory_excludes_local_only_and_deferred_tools(self):
        expected = {
            "network_scan": "nmap",
            "iam_scan": "cloudsplaining",
            "ldap_scan": "ldapdomaindump",
            "default_creds_scan": "changeme",
            "gitleaks": "gitleaks",
            "zap_scan": "zap-baseline.py",
            "dom_webapp_scan": "zap-full-scan.py",
        }
        inventory = {
            "available": {
                "network_scan": "/usr/bin/nmap",
                "iam_scan": "/usr/local/bin/cloudsplaining",
            },
            "missing": [
                {"tool": "ldap_scan", "binary": "ldapdomaindump"},
                {"tool": "default_creds_scan", "binary": "changeme"},
                {"tool": "gitleaks", "binary": "gitleaks"},
                {"tool": "zap_scan", "binary": "zap-baseline.py"},
                {"tool": "dom_webapp_scan", "binary": "zap-full-scan.py"},
            ],
        }

        summary = classify_inventory(expected, inventory)

        self.assertEqual(set(summary["hosted_expected"]), {"network_scan", "gitleaks"})
        self.assertEqual(set(summary["hosted_available"]), {"network_scan"})
        self.assertEqual(
            [(item["tool"], item["installed"]) for item in summary["local_only"]],
            [("iam_scan", True), ("ldap_scan", False)],
        )
        self.assertEqual([item["tool"] for item in summary["dedicated_worker"]], ["zap_scan", "dom_webapp_scan"])
        self.assertEqual([item["tool"] for item in summary["paused"]], ["default_creds_scan"])
        self.assertEqual(summary["unexpected"], [{"tool": "gitleaks", "binary": "gitleaks"}])
