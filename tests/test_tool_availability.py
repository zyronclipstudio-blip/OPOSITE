"""Safety checks for local-only and repository-backed tools."""

import importlib
import unittest
from unittest.mock import patch

from engine import registry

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
        }
        self.assertTrue(expected.issubset(LOCAL_ONLY_BINARIES))
        for binary in expected:
            with self.subTest(binary=binary):
                self.assertEqual(_service_url_for_binary(binary), "")

    def test_local_only_tool_is_available_when_installed_on_this_machine(self):
        from engine.adapters import base as adapter_base
        with unittest.mock.patch.object(adapter_base.shutil, "which", return_value="/usr/bin/prowler"), \
             unittest.mock.patch.object(adapter_base, "_resolved_commands", return_value={}):
            self.assertTrue(adapter_base.check_binary("prowler"))


    def test_every_local_only_registered_adapter_fails_closed(self):
        targets = {
            "default_creds_scan": "owned.invalid",
            "cloud_scan": "aws",
            "cloud_config_scan": "aws",
            "ldap_dump_scan": "owned.invalid",
            "secrets_dump_scan": "owned.invalid",
            "ad_map_scan": "owned.invalid",
            "k8s_compliance_scan": "owned-cluster",
            "iam_risk_scan": "aws",
            "docker_host_scan": "docker",
            "kerberoast_scan": "owned.invalid",
            "proto_pollution_scan": "owned.invalid",
        }
        actual = {
            tool for tool, binary in registry._BINARY_NAMES.items()
            if binary in LOCAL_ONLY_BINARIES
        }
        self.assertEqual(set(targets), actual)

        for tool, target in targets.items():
            handler = registry._REGISTRY[tool]
            module = importlib.import_module(handler.__module__)
            with self.subTest(tool=tool), patch.object(
                module, "check_binary", return_value=False
            ) as check, patch.object(module, "run") as run:
                result = handler(target)

            self.assertFalse(result.ok)
            self.assertTrue(result.error)
            self.assertTrue(
                "local-only" in result.error.lower()
                or "deferred" in result.error.lower()
                or "not installed" in result.error.lower(),
                result.error,
            )
            check.assert_called_once_with(registry._BINARY_NAMES[tool])
            run.assert_not_called()

    def test_real_registry_inventory_accounts_for_every_binary(self):
        expected = {
            tool: binary for tool, binary in registry._BINARY_NAMES.items()
            if isinstance(binary, str) and binary.strip()
        }
        dedicated = {"zap-baseline.py", "zap-full-scan.py"}
        available = {
            tool: f"/usr/local/bin/{binary}"
            for tool, binary in expected.items()
            if binary not in LOCAL_ONLY_BINARIES and binary not in dedicated
        }
        missing = [
            {"tool": tool, "binary": binary}
            for tool, binary in expected.items()
            if tool not in available
        ]

        summary = classify_inventory(expected, {"available": available, "missing": missing})

        self.assertEqual(len(registry._REGISTRY), 106)
        self.assertEqual(len(expected), 103)
        self.assertEqual(len(summary["hosted_expected"]), 90)
        self.assertEqual(len(summary["hosted_available"]), 90)
        self.assertEqual(len(summary["local_only"]), 10)
        self.assertEqual(len(summary["dedicated_worker"]), 2)
        self.assertEqual(len(summary["paused"]), 1)
        self.assertEqual(summary["unexpected"], [])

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
