import os
import unittest
from types import SimpleNamespace
from unittest.mock import patch
from engine import registry, installer
from engine.adapters import bloodyad_adapter, certipy_adapter, cloudfox_adapter, sharphound_adapter, winpeas_adapter, snaffler_adapter, ad_delegation_adapter, sqlrecon_adapter, crassus_adapter
from engine.adapters import base as adapter_base
from parser.dictionary import parse
from parser.explanations import get_explanation
from gui.tool_operations import SINGLE_MODE_OPERATION_LABELS, build_operation_intent, operation_labels

class ProToolParserTests(unittest.TestCase):
    def test_new_pro_phrases_resolve_to_exact_tools_and_targets(self):
        cases = {
            "find vulnerable certificate templates on dc01.example.internal": ("adcs_scan", "dc01.example.internal"),
            "find writable active directory objects on dc01.example.internal": ("ad_writable_scan", "dc01.example.internal"),
            "enumerate active directory trusts on dc01.example.internal": ("ad_trusts_scan", "dc01.example.internal"),
            "map aws iam permissions using profile audit-readonly": ("aws_iam_map_scan", "audit-readonly"),
            "enumerate aws iam role trusts using profile audit-readonly": ("aws_role_trusts_scan", "audit-readonly"),
            "enumerate aws resource trusts using profile audit-readonly": ("aws_resource_trusts_scan", "audit-readonly"),
            "enumerate aws public endpoints using profile audit-readonly": ("aws_public_endpoints_scan", "audit-readonly"),
            "enumerate aws network ports using profile audit-readonly": ("aws_network_ports_scan", "audit-readonly"),
            "enumerate aws eks clusters using profile audit-readonly": ("aws_eks_inventory_scan", "audit-readonly"),
            "enumerate aws ecr repositories using profile audit-readonly": ("aws_ecr_inventory_scan", "audit-readonly"),
            "enumerate aws iam principals using profile audit-readonly": ("aws_iam_principals_scan", "audit-readonly"),
            "enumerate aws access key metadata using profile audit-readonly": ("aws_access_key_inventory_scan", "audit-readonly"),
            "enumerate aws organization accounts using profile audit-readonly": ("aws_org_accounts_scan", "audit-readonly"),
            "run sharphound dc only collection for example.internal": ("ad_bloodhound_collect_scan", "example.internal"),
            "analyze procmon trace C:/security/ProcMon Boot Log.PML": ("crassus_local_privesc_scan", "C:/security/ProcMon Boot Log.PML"),
            "collect sccm attack paths for example.internal": ("sccm_attack_path_scan", "example.internal"),
            "run local windows system and user enumeration with winpeas": ("winpeas_local_enum_scan", None),
            "hunt for interesting files on smb shares on files01.example.internal with snaffler": ("snaffler_share_hunt_scan", "files01.example.internal"),
            "find active directory delegation paths on example.internal": ("ad_delegation_scan", "example.internal"),
            "enumerate microsoft sql server info on sql01.example.internal": ("mssql_info_scan", "sql01.example.internal"),
            "enumerate linked sql servers on sql01.example.internal": ("mssql_linked_servers_scan", "sql01.example.internal"),
            "find sql server impersonation permissions on sql01.example.internal": ("mssql_impersonation_enum_scan", "sql01.example.internal"),
            "enumerate databases on sql server sql01.example.internal": ("mssql_databases_scan", "sql01.example.internal"),
            "enumerate sql server users on sql01.example.internal": ("mssql_users_scan", "sql01.example.internal"),
            "check sql server audit status on sql01.example.internal": ("mssql_audit_status_scan", "sql01.example.internal"),
            "check linked sql server rpc status on sql01.example.internal": ("mssql_rpc_status_scan", "sql01.example.internal"),
            "show my sql server privileges on sql01.example.internal": ("mssql_whoami_scan", "sql01.example.internal"),
            "enumerate sql server spns in domain example.internal": ("mssql_spn_enum_scan", "example.internal"),
        }
        for phrase, expected in cases.items():
            with self.subTest(phrase=phrase):
                intent = parse(phrase)
                self.assertIsNotNone(intent)
                self.assertEqual((intent.tool, intent.target), expected)

    def test_new_pro_tools_have_help_and_studio_labels(self):
        for tool in ("adcs_scan", "ad_writable_scan", "ad_trusts_scan", "aws_iam_map_scan", "aws_role_trusts_scan", "aws_resource_trusts_scan", "aws_public_endpoints_scan", "aws_network_ports_scan", "aws_eks_inventory_scan", "aws_ecr_inventory_scan", "aws_iam_principals_scan", "aws_access_key_inventory_scan", "aws_org_accounts_scan", "ad_bloodhound_collect_scan", "winpeas_local_enum_scan", "snaffler_share_hunt_scan", "crassus_local_privesc_scan"):
            with self.subTest(tool=tool):
                self.assertIsNotNone(get_explanation(tool))
                self.assertIn(tool, SINGLE_MODE_OPERATION_LABELS)
                if tool == "winpeas_local_enum_scan":
                    self.assertEqual(len(operation_labels(tool)), 1)
                target = "C:/security/ProcMon Boot Log.PML" if tool == "crassus_local_privesc_scan" else "audit-readonly" if tool in {"aws_iam_map_scan", "aws_role_trusts_scan"} else "example.internal" if tool == "ad_bloodhound_collect_scan" else None if tool == "winpeas_local_enum_scan" else "dc01.example.internal"
                self.assertEqual(build_operation_intent(tool, target, "").tool, tool)

class CertipyAdapterTests(unittest.TestCase):
    def test_requires_fqdn_and_ticket_cache_before_execution(self):
        with patch.dict(os.environ, {}, clear=True), patch.object(certipy_adapter, "check_binary") as binary:
            self.assertFalse(certipy_adapter.scan("https://example.com").ok)
            result = certipy_adapter.scan("dc01.example.internal")
            self.assertFalse(result.ok)
            self.assertIn("KRB5CCNAME", result.error)
            binary.assert_not_called()

    @patch.dict(os.environ, {"KRB5CCNAME": "FILE:C:/tickets/user.ccache"})
    @patch.object(certipy_adapter, "run")
    @patch.object(certipy_adapter, "check_binary", return_value=True)
    def test_only_runs_read_only_dc_only_discovery(self, _binary, run_tool):
        run_tool.return_value = SimpleNamespace(returncode=0, stdout="Template: Example\n", stderr="")
        result = certipy_adapter.scan("dc01.example.internal")
        self.assertTrue(result.ok)
        self.assertEqual(run_tool.call_args.args[0], ["certipy", "find", "-target", "dc01.example.internal", "-k", "-no-pass", "-dc-only", "-enabled", "-vulnerable", "-stdout"])

class BloodyADAdapterTests(unittest.TestCase):
    @patch.dict(os.environ, {"KRB5CCNAME": "FILE:C:/tickets/user.ccache"})
    @patch.object(bloodyad_adapter, "run")
    @patch.object(bloodyad_adapter, "check_binary", return_value=True)
    def test_writable_objects_uses_read_only_get_command(self, _binary, run_tool):
        run_tool.return_value = SimpleNamespace(returncode=0, stdout='["CN=Example"]', stderr="")
        self.assertTrue(bloodyad_adapter.scan_writable("dc01.example.internal").ok)
        self.assertEqual(run_tool.call_args.args[0], ["bloodyAD", "-k", "--json", "--host", "dc01.example.internal", "get", "writable"])

    @patch.dict(os.environ, {"KRB5CCNAME": "FILE:C:/tickets/user.ccache"})
    @patch.object(bloodyad_adapter, "run")
    @patch.object(bloodyad_adapter, "check_binary", return_value=True)
    def test_trusts_uses_read_only_get_command(self, _binary, run_tool):
        run_tool.return_value = SimpleNamespace(returncode=0, stdout="Trust: example.internal", stderr="")
        self.assertTrue(bloodyad_adapter.scan_trusts("dc01.example.internal").ok)
        self.assertEqual(run_tool.call_args.args[0], ["bloodyAD", "-k", "--json", "--host", "dc01.example.internal", "get", "trusts"])

class CloudFoxAdapterTests(unittest.TestCase):
    @patch.object(cloudfox_adapter, "run")
    @patch.object(cloudfox_adapter, "check_binary", return_value=True)
    def test_maps_iam_permissions_for_named_local_profile(self, _binary, run_tool):
        run_tool.return_value = SimpleNamespace(returncode=0, stdout="iam:ListRoles", stderr="")
        self.assertTrue(cloudfox_adapter.scan_permissions("audit-readonly").ok)
        self.assertEqual(run_tool.call_args.args[0], ["cloudfox", "aws", "permissions", "--profile", "audit-readonly"])

    def test_rejects_profile_text_that_could_become_extra_arguments(self):
        with patch.object(cloudfox_adapter, "check_binary") as binary:
            self.assertFalse(cloudfox_adapter.scan_permissions("audit --all-profiles").ok)
            binary.assert_not_called()

class SharpHoundAdapterTests(unittest.TestCase):
    @patch.object(sharphound_adapter.os.path, "isfile", return_value=True)
    @patch.object(sharphound_adapter.os, "makedirs")
    @patch.object(sharphound_adapter, "run")
    @patch.object(sharphound_adapter, "check_binary", return_value=True)
    def test_uses_dc_only_stealth_collection_and_local_archive(self, _binary, run_tool, _mkdir, _isfile):
        run_tool.return_value = SimpleNamespace(returncode=0, stdout="Collected domain metadata", stderr="")
        result = sharphound_adapter.scan("example.internal")
        self.assertTrue(result.ok)
        args = run_tool.call_args.args[0]
        self.assertEqual(args[:8], ["SharpHound.exe", "-c", "DCOnly", "-d", "example.internal", "--stealth", "--memcache", "--outputdirectory"])
        self.assertIn("--zipfilename", args)
        self.assertNotIn("--domaincontroller", args)
        self.assertTrue(any("Collection archive saved locally:" in item for item in result.findings))


class ProTierCatalogTests(unittest.TestCase):
    def test_new_tools_are_pro_and_local_only(self):
        expected = {"adcs_scan", "ad_writable_scan", "ad_trusts_scan", "aws_iam_map_scan", "crassus_local_privesc_scan", "sccm_attack_path_scan"}
        self.assertTrue(expected.issubset(registry._REGISTRY))
        self.assertTrue(all(registry.tier_for(tool) == "pro" for tool in expected))
        self.assertEqual(sum(registry.tier_for(tool) == "pro" for tool in registry._REGISTRY), 50)
        from engine.adapters.base import LOCAL_ONLY_BINARIES
        self.assertTrue({"certipy", "bloodyAD", "cloudfox", "SharpHound.exe", "winPEASany_ofs.exe", "Snaffler.exe", "findDelegation.py", "SQLRecon.exe", "Crassus.exe", "openhound"}.issubset(LOCAL_ONLY_BINARIES))

    def test_installer_metadata_uses_official_upstream_sources(self):
        self.assertIn("certipy-ad", installer._INSTALL_COMMANDS["certipy"]["winget"])
        self.assertIn("bloodyAD", installer._INSTALL_COMMANDS["bloodyAD"]["winget"])
        self.assertIn("https://github.com/BishopFox/cloudfox/releases", installer._MANUAL_DOWNLOAD_URLS["cloudfox"])
        self.assertIn("https://github.com/SpecterOps/SharpHound/releases", installer._MANUAL_DOWNLOAD_URLS["SharpHound.exe"])
        self.assertIn("https://github.com/peass-ng/PEASS-ng/releases", installer._MANUAL_DOWNLOAD_URLS["winPEASany_ofs.exe"])
        self.assertIn("https://github.com/SnaffCon/Snaffler/releases", installer._MANUAL_DOWNLOAD_URLS["Snaffler.exe"])
        self.assertIn("impacket", installer._INSTALL_COMMANDS["findDelegation.py"]["winget"])
        self.assertIn("https://github.com/skahwah/SQLRecon/releases", installer._MANUAL_DOWNLOAD_URLS["SQLRecon.exe"])
        self.assertIn("https://github.com/vu-ls/Crassus/tree/main/binaries", installer._MANUAL_DOWNLOAD_URLS["Crassus.exe"])
        self.assertIn("https://github.com/SpecterOps/ConfigManBearPig", installer._MANUAL_DOWNLOAD_URLS["openhound"])
        self.assertEqual(installer._UNSUPPORTED_RUNTIME_TOOLS["openhound"][0], "system Python 3.13 or 3.14 plus uv")
        self.assertIsNone(installer.get_install_plan("openhound"))

    def test_credential_bound_tools_never_route_to_remote_workers(self):
        for binary in ("certipy", "bloodyAD", "cloudfox", "SharpHound.exe", "winPEASany_ofs.exe", "Snaffler.exe", "findDelegation.py", "SQLRecon.exe", "Crassus.exe", "openhound"):
            with self.subTest(binary=binary):
                self.assertEqual(adapter_base._service_url_for_binary(binary), "")

class CloudFoxRoleTrustAdapterTests(unittest.TestCase):
    @patch.object(cloudfox_adapter, "run")
    @patch.object(cloudfox_adapter, "check_binary", return_value=True)
    def test_maps_role_trusts_without_assuming_roles(self, _binary, run_tool):
        run_tool.return_value = SimpleNamespace(returncode=0, stdout="Role trust: account", stderr="")
        result = cloudfox_adapter.scan_role_trusts("audit-readonly")
        self.assertTrue(result.ok)
        self.assertEqual(run_tool.call_args.args[0], ["cloudfox", "aws", "role-trusts", "--profile", "audit-readonly"])


class CloudFoxAdditionalReadOnlyModuleTests(unittest.TestCase):
    @patch.object(cloudfox_adapter, "run")
    @patch.object(cloudfox_adapter, "check_binary", return_value=True)
    def test_resource_trusts_module(self, _binary, run_tool):
        run_tool.return_value = SimpleNamespace(returncode=0, stdout="Resource trust", stderr="")
        self.assertTrue(cloudfox_adapter.scan_resource_trusts("audit-readonly").ok)
        self.assertEqual(run_tool.call_args.args[0], ["cloudfox", "aws", "resource-trusts", "--profile", "audit-readonly"])

    @patch.object(cloudfox_adapter, "run")
    @patch.object(cloudfox_adapter, "check_binary", return_value=True)
    def test_endpoints_module_does_not_probe_discovered_hosts(self, _binary, run_tool):
        run_tool.return_value = SimpleNamespace(returncode=0, stdout="https://api.example.test", stderr="")
        self.assertTrue(cloudfox_adapter.scan_endpoints("audit-readonly").ok)
        self.assertEqual(run_tool.call_args.args[0], ["cloudfox", "aws", "endpoints", "--profile", "audit-readonly"])

    @patch.object(cloudfox_adapter, "run")
    @patch.object(cloudfox_adapter, "check_binary", return_value=True)
    def test_network_ports_module_uses_cloud_metadata_only(self, _binary, run_tool):
        run_tool.return_value = SimpleNamespace(returncode=0, stdout="tcp/443", stderr="")
        self.assertTrue(cloudfox_adapter.scan_network_ports("audit-readonly").ok)
        self.assertEqual(run_tool.call_args.args[0], ["cloudfox", "aws", "network-ports", "--profile", "audit-readonly"])


class SnafflerAdapterTests(unittest.TestCase):
    @patch.object(snaffler_adapter, "run")
    @patch.object(snaffler_adapter, "check_binary", return_value=True)
    def test_limits_file_hunt_to_one_host_and_does_not_copy_files(self, _binary, run_tool):
        run_tool.return_value = SimpleNamespace(returncode=0, stdout="Interesting file path", stderr="")
        result = snaffler_adapter.scan("files01.example.internal")
        self.assertTrue(result.ok)
        args = run_tool.call_args.args[0]
        self.assertEqual(args, ["Snaffler.exe", "-n", "files01.example.internal", "-s", "-v", "data", "-x", "8"])
        self.assertNotIn("-m", args)

    def test_rejects_url_and_multi_host_input(self):
        with patch.object(snaffler_adapter, "check_binary") as binary:
            self.assertFalse(snaffler_adapter.scan("https://example.com").ok)
            self.assertFalse(snaffler_adapter.scan("host1.example.internal,host2.example.internal").ok)
            binary.assert_not_called()


class CloudFoxCloudInventoryTests(unittest.TestCase):
    def _assert_module(self, method, module):
        with patch.object(cloudfox_adapter, "check_binary", return_value=True), patch.object(cloudfox_adapter, "run") as run_tool:
            run_tool.return_value = SimpleNamespace(returncode=0, stdout="inventory", stderr="")
            result = method("audit-readonly")
            self.assertTrue(result.ok)
            self.assertEqual(run_tool.call_args.args[0], ["cloudfox", "aws", module, "--profile", "audit-readonly"])

    def test_eks_inventory(self):
        self._assert_module(cloudfox_adapter.scan_eks, "eks")

    def test_ecr_inventory_does_not_pull_images(self):
        self._assert_module(cloudfox_adapter.scan_ecr, "ecr")

    def test_iam_principal_inventory(self):
        self._assert_module(cloudfox_adapter.scan_principals, "principals")


class ADDelegationAdapterTests(unittest.TestCase):
    @patch.dict(os.environ, {"KRB5CCNAME": "FILE:C:/tickets/user.ccache"})
    @patch.object(ad_delegation_adapter, "run")
    @patch.object(ad_delegation_adapter, "check_binary", return_value=True)
    def test_uses_existing_ticket_and_read_only_finddelegation(self, _binary, run_tool):
        run_tool.return_value = SimpleNamespace(returncode=0, stdout="Unconstrained delegation: host01$", stderr="")
        result = ad_delegation_adapter.scan("example.internal")
        self.assertTrue(result.ok)
        self.assertEqual(run_tool.call_args.args[0], ["findDelegation.py", "example.internal/", "-k", "-no-pass", "-target-domain", "example.internal"])

    def test_requires_ticket_cache_and_rejects_url_target(self):
        with patch.dict(os.environ, {}, clear=True), patch.object(ad_delegation_adapter, "check_binary") as binary:
            self.assertFalse(ad_delegation_adapter.scan("https://example.com").ok)
            result = ad_delegation_adapter.scan("example.internal")
            self.assertFalse(result.ok)
            self.assertIn("KRB5CCNAME", result.error)
            binary.assert_not_called()


class SQLReconAdapterTests(unittest.TestCase):
    @patch.object(sqlrecon_adapter, "run")
    @patch.object(sqlrecon_adapter, "check_binary", return_value=True)
    def test_sql_spn_enumeration_uses_current_windows_identity(self, _binary, run_tool):
        run_tool.return_value = SimpleNamespace(returncode=0, stdout="MSSQLSvc/sql01.example.internal", stderr="")
        result = sqlrecon_adapter.scan_spns("example.internal")
        self.assertTrue(result.ok)
        self.assertEqual(run_tool.call_args.args[0], ["SQLRecon.exe", "/e:SqlSpns", "/d:example.internal"])

    @patch.object(sqlrecon_adapter, "run")
    @patch.object(sqlrecon_adapter, "check_binary", return_value=True)
    def test_info_uses_unauthenticated_read_only_enumeration(self, _binary, run_tool):
        run_tool.return_value = SimpleNamespace(returncode=0, stdout="SQL Server version", stderr="")
        result = sqlrecon_adapter.scan_info("sql01.example.internal")
        self.assertTrue(result.ok)
        self.assertEqual(run_tool.call_args.args[0], ["SQLRecon.exe", "/e:Info", "/h:sql01.example.internal"])

    @patch.object(sqlrecon_adapter, "run")
    @patch.object(sqlrecon_adapter, "check_binary", return_value=True)
    def test_link_enumeration_uses_windows_token_only(self, _binary, run_tool):
        run_tool.return_value = SimpleNamespace(returncode=0, stdout="Linked server: SQL02", stderr="")
        result = sqlrecon_adapter.scan_links("sql01.example.internal")
        self.assertTrue(result.ok)
        self.assertEqual(run_tool.call_args.args[0], ["SQLRecon.exe", "/a:WinToken", "/h:sql01.example.internal", "/m:Links"])

    @patch.object(sqlrecon_adapter, "run")
    @patch.object(sqlrecon_adapter, "check_binary", return_value=True)
    def test_impersonation_module_only_enumerates_grants(self, _binary, run_tool):
        run_tool.return_value = SimpleNamespace(returncode=0, stdout="Can impersonate: user", stderr="")
        result = sqlrecon_adapter.scan_impersonation("sql01.example.internal")
        self.assertTrue(result.ok)
        self.assertEqual(run_tool.call_args.args[0], ["SQLRecon.exe", "/a:WinToken", "/h:sql01.example.internal", "/m:Impersonate"])


class CloudFoxAccessKeyAndOrgTests(unittest.TestCase):
    def _assert_module(self, method, module):
        with patch.object(cloudfox_adapter, "check_binary", return_value=True), patch.object(cloudfox_adapter, "run") as run_tool:
            run_tool.return_value = SimpleNamespace(returncode=0, stdout="metadata", stderr="")
            result = method("audit-readonly")
            self.assertTrue(result.ok)
            self.assertEqual(run_tool.call_args.args[0], ["cloudfox", "aws", module, "--profile", "audit-readonly"])

    def test_access_key_inventory_does_not_fetch_secret_values(self):
        self._assert_module(cloudfox_adapter.scan_access_keys, "access-keys")

    def test_organization_account_inventory(self):
        self._assert_module(cloudfox_adapter.scan_orgs, "orgs")


class WinPEASAdapterTests(unittest.TestCase):
    @patch.object(winpeas_adapter, "run")
    @patch.object(winpeas_adapter, "check_binary", return_value=True)
    def test_runs_only_bounded_local_system_and_user_checks(self, _binary, run_tool):
        run_tool.return_value = SimpleNamespace(returncode=0, stdout="Windows version\\nUser context\\n", stderr="")
        result = winpeas_adapter.scan()
        self.assertTrue(result.ok)
        self.assertEqual(run_tool.call_args.args[0], ["winPEASany_ofs.exe", "systeminfo", "userinfo"])
        self.assertEqual(result.target, "This PC")

    def test_missing_binary_fails_without_execution(self):
        with patch.object(winpeas_adapter, "check_binary", return_value=False), patch.object(winpeas_adapter, "run") as run_tool:
            result = winpeas_adapter.scan()
            self.assertFalse(result.ok)
            run_tool.assert_not_called()


if __name__ == "__main__":
    unittest.main()
