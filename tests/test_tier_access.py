import unittest
from unittest.mock import patch

from engine import registry


class TierAccessTests(unittest.TestCase):
    @patch("gui.theme.get_unlocked_tiers", return_value=["standard"])
    def test_standard_is_always_available(self, _tiers):
        self.assertEqual(registry.tier_access_error("port_scan"), "")

    @patch("gui.theme.get_unlocked_tiers", return_value=["standard"])
    def test_pro_is_blocked_without_license(self, _tiers):
        self.assertIn("Pro license required", registry.tier_access_error("websocket_scan"))

    @patch("gui.theme.get_unlocked_tiers", return_value=["standard", "pro"])
    def test_pro_is_available_when_unlocked(self, _tiers):
        self.assertEqual(registry.tier_access_error("websocket_scan"), "")

    @patch("gui.theme.get_unlocked_tiers", return_value=["standard"])
    def test_every_pro_tool_is_blocked_without_pro_license(self, _tiers):
        for tool in ("websocket_scan", "adcs_scan", "ad_writable_scan", "ad_trusts_scan", "aws_iam_map_scan", "aws_role_trusts_scan", "aws_resource_trusts_scan", "aws_public_endpoints_scan", "aws_network_ports_scan", "aws_eks_inventory_scan", "aws_ecr_inventory_scan", "aws_iam_principals_scan", "aws_access_key_inventory_scan", "aws_org_accounts_scan", "aws_buckets_scan", "aws_codebuild_scan", "aws_databases_scan", "aws_ecs_tasks_scan", "aws_elastic_network_interfaces_scan", "aws_filesystems_scan", "aws_instances_scan", "aws_inventory_scan", "aws_lambda_scan", "aws_outbound_assumed_roles_scan", "aws_ram_scan", "aws_route53_scan", "aws_tags_scan", "aws_workloads_scan", "aws_ds_scan", "aws_sns_scan", "aws_sqs_scan", "aws_secrets_scan", "aws_cape_scan", "aws_pmapper_scan", "ad_bloodhound_collect_scan", "winpeas_local_enum_scan", "snaffler_share_hunt_scan", "ad_delegation_scan", "mssql_info_scan", "mssql_linked_servers_scan", "mssql_impersonation_enum_scan", "mssql_databases_scan", "mssql_users_scan", "mssql_audit_status_scan", "mssql_rpc_status_scan", "mssql_whoami_scan", "mssql_spn_enum_scan", "android_runtime_enum_scan", "crassus_local_privesc_scan", "sccm_attack_path_scan"):
            with self.subTest(tool=tool):
                self.assertIn("Pro license required", registry.tier_access_error(tool))

    @patch("gui.theme.get_unlocked_tiers", side_effect=RuntimeError("settings unavailable"))
    def test_paid_tier_fails_closed_if_license_state_cannot_be_read(self, _tiers):
        self.assertIn("Execution is blocked", registry.tier_access_error("websocket_scan"))

    @patch("engine.registry._REGISTRY")
    @patch("gui.theme.get_unlocked_tiers", return_value=["standard"])
    def test_registry_run_blocks_before_adapter_execution(self, _tiers, handlers):
        from unittest.mock import Mock
        handler = Mock()
        handlers.get.return_value = handler
        result = registry.run("websocket_scan", "wss://owned.example/ws")
        self.assertFalse(result.ok)
        self.assertIn("Pro license required", result.error)
        handler.assert_not_called()


if __name__ == "__main__":
    unittest.main()
