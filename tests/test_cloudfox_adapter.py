"""Offline command-contract tests for every CloudFox-backed AWS tool.

These tests mock the process boundary. They verify routing and safe profile
validation without contacting AWS or requiring real credentials.
"""

import unittest
from types import SimpleNamespace
from unittest.mock import patch

from engine.adapters import cloudfox_adapter
from engine import registry


class CloudFoxAdapterTests(unittest.TestCase):
    OPERATIONS = {
        "aws_iam_map_scan": ("scan_permissions", "permissions"),
        "aws_role_trusts_scan": ("scan_role_trusts", "role-trusts"),
        "aws_resource_trusts_scan": ("scan_resource_trusts", "resource-trusts"),
        "aws_public_endpoints_scan": ("scan_endpoints", "endpoints"),
        "aws_network_ports_scan": ("scan_network_ports", "network-ports"),
        "aws_eks_inventory_scan": ("scan_eks", "eks"),
        "aws_ecr_inventory_scan": ("scan_ecr", "ecr"),
        "aws_iam_principals_scan": ("scan_principals", "principals"),
        "aws_access_key_inventory_scan": ("scan_access_keys", "access-keys"),
        "aws_org_accounts_scan": ("scan_orgs", "orgs"),
        "aws_buckets_scan": ("scan_buckets", "buckets"),
        "aws_codebuild_scan": ("scan_codebuild", "codebuild"),
        "aws_databases_scan": ("scan_databases", "databases"),
        "aws_ecs_tasks_scan": ("scan_ecs_tasks", "ecs-tasks"),
        "aws_elastic_network_interfaces_scan": (
            "scan_elastic_network_interfaces", "elastic-network-interfaces"
        ),
        "aws_filesystems_scan": ("scan_filesystems", "filesystems"),
        "aws_instances_scan": ("scan_instances", "instances"),
        "aws_inventory_scan": ("scan_inventory", "inventory"),
        "aws_lambda_scan": ("scan_lambda", "lambda"),
        "aws_outbound_assumed_roles_scan": (
            "scan_outbound_assumed_roles", "outbound-assumed-roles"
        ),
        "aws_ram_scan": ("scan_ram", "ram"),
        "aws_route53_scan": ("scan_route53", "route53"),
        "aws_tags_scan": ("scan_tags", "tags"),
        "aws_workloads_scan": ("scan_workloads", "workloads"),
        "aws_ds_scan": ("scan_ds", "ds"),
        "aws_sns_scan": ("scan_sns", "sns"),
        "aws_sqs_scan": ("scan_sqs", "sqs"),
        "aws_secrets_scan": ("scan_secrets", "secrets"),
        "aws_cape_scan": ("scan_cape", "cape"),
        "aws_pmapper_scan": ("scan_pmapper", "pmapper"),
    }

    def test_every_registered_aws_tool_routes_to_its_expected_cloudfox_module(self):
        self.assertEqual(len(self.OPERATIONS), 30)
        for tool, (method_name, module) in self.OPERATIONS.items():
            with self.subTest(tool=tool):
                method = getattr(cloudfox_adapter, method_name)
                self.assertIs(registry._REGISTRY[tool], method)
                with (
                    patch.object(cloudfox_adapter, "check_binary", return_value=True),
                    patch.object(
                        cloudfox_adapter,
                        "run",
                        return_value=SimpleNamespace(
                            returncode=0, stdout="fixture result\\n", stderr=""
                        ),
                    ) as run,
                ):
                    result = method("audit-readonly")
                run.assert_called_once_with(
                    ["cloudfox", "aws", module, "--profile", "audit-readonly"],
                    timeout=240,
                )
                self.assertTrue(result.ok)
                self.assertEqual(result.target, "audit-readonly")
                self.assertEqual(result.findings, ["fixture result"])

    def test_invalid_profile_is_rejected_before_binary_or_process_access(self):
        for profile in ("", "../default", "profile name", "x;whoami", "-profile"):
            with self.subTest(profile=profile):
                with (
                    patch.object(cloudfox_adapter, "check_binary") as check,
                    patch.object(cloudfox_adapter, "run") as run,
                ):
                    result = cloudfox_adapter.scan_permissions(profile)
                self.assertFalse(result.ok)
                self.assertIn("valid local AWS CLI profile", result.error)
                check.assert_not_called()
                run.assert_not_called()

    def test_missing_binary_returns_install_guidance_without_running(self):
        with (
            patch.object(cloudfox_adapter, "check_binary", return_value=False),
            patch.object(cloudfox_adapter, "run") as run,
        ):
            result = cloudfox_adapter.scan_permissions("audit-readonly")
        self.assertFalse(result.ok)
        self.assertIn("official Windows release", result.error)
        run.assert_not_called()

    def test_timeout_is_reported_as_a_stopped_operation(self):
        import subprocess

        with (
            patch.object(cloudfox_adapter, "check_binary", return_value=True),
            patch.object(
                cloudfox_adapter, "run", side_effect=subprocess.TimeoutExpired("cloudfox", 240)
            ),
        ):
            result = cloudfox_adapter.scan_buckets("audit-readonly")
        self.assertFalse(result.ok)
        self.assertIn("exceeded 240 seconds", result.error)

    def test_process_failure_is_not_reported_as_success(self):
        with (
            patch.object(cloudfox_adapter, "check_binary", return_value=True),
            patch.object(
                cloudfox_adapter,
                "run",
                return_value=SimpleNamespace(
                    returncode=2, stdout="", stderr="profile not found"
                ),
            ),
        ):
            result = cloudfox_adapter.scan_inventory("audit-readonly")
        self.assertFalse(result.ok)
        self.assertIn("profile not found", result.error)


if __name__ == "__main__":
    unittest.main()
