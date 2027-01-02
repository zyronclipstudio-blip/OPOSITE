"""Tests for Kali package discovery, tiering and safe APT command construction."""
import subprocess
import unittest
from unittest.mock import Mock

from engine.kali_catalog import (
    KALI_GROUPS, KaliCatalogError, KaliPackageCatalog, _direct_dependencies,
    classify_tier, _has_offensive_purpose, _is_tool_package, _package_metadata_from_apt,
    _OFFENSIVE_PACKAGE_ALLOWLIST, KALI_PACKAGE_TIERS, KALI_SAFE_PROBES,
    KALI_PROBE_SUCCESS_MARKERS, KALI_INSTALL_EXTRA_PACKAGES,
    KALI_MANUAL_PROBE_REASONS,
)


class KaliCatalogTests(unittest.TestCase):
    def test_uses_kali_group_membership_for_tier_defaults(self):
        self.assertEqual(classify_tier("nmap", ["standard"]), "standard")
        self.assertEqual(classify_tier("hashcat", ["pro"]), "pro")
        self.assertEqual(classify_tier("metasploit-framework", ["standard"]), "pro_max")
        self.assertEqual(classify_tier("shared-tool", ["standard", "pro"]), "pro")
        self.assertEqual(classify_tier("masscan", ["standard"]), "pro")
        self.assertEqual(classify_tier("mitmproxy", ["standard"]), "pro")
        self.assertEqual(classify_tier("bettercap", ["standard"]), "pro")
        self.assertEqual(classify_tier("responder", ["standard"]), "pro_max")
        self.assertIn("kali-tools-top10", KALI_GROUPS)
        with self.assertRaises(ValueError):
            classify_tier("unclassified-tool", [])

    def test_allowlist_contains_only_the_reviewed_catalogue_set(self):
        self.assertEqual(len(_OFFENSIVE_PACKAGE_ALLOWLIST), 42)
        self.assertNotIn("spiderfoot", _OFFENSIVE_PACKAGE_ALLOWLIST)
        self.assertNotIn("armitage", _OFFENSIVE_PACKAGE_ALLOWLIST)
        self.assertNotIn("wifite", _OFFENSIVE_PACKAGE_ALLOWLIST)

    def test_dependency_parser_ignores_non_dependency_lines_and_deduplicates(self):
        output = (
            "nmap\n  Depends: libpcap0.8\n  Depends: nmap-common\n"
            "  Recommends: zenmap\n  Depends: nmap-common\n"
        )
        self.assertEqual(_direct_dependencies(output), ["libpcap0.8", "nmap-common"])

    def test_apt_metadata_parser_extracts_upstream_fields(self):
        metadata = _package_metadata_from_apt(
            "Package: nmap\nVersion: 7.95\nDescription: Network mapper\nHomepage: https://nmap.org\nMaintainer: Kali Developers"
        )
        self.assertEqual(metadata["nmap"]["version"], "7.95")
        self.assertEqual(metadata["nmap"]["description"], "Network mapper")
        self.assertEqual(metadata["nmap"]["homepage"], "https://nmap.org")
    def test_excludes_defensive_products_and_support_packages(self):
        self.assertTrue(_is_tool_package("nmap"))
        self.assertTrue(_is_tool_package("metasploit-framework"))
        self.assertFalse(_is_tool_package("trivy"))
        self.assertFalse(_is_tool_package("gitleaks"))
        self.assertFalse(_is_tool_package("libpcap0.8"))
        self.assertFalse(_is_tool_package("nmap-common"))
        self.assertFalse(_is_tool_package("apache2"))
        self.assertFalse(_is_tool_package("sqlitebrowser"))
        self.assertFalse(_is_tool_package("wireshark"))
        self.assertFalse(_is_tool_package("gvm"))
        self.assertFalse(_is_tool_package("python3-impacket"))
        self.assertFalse(_is_tool_package("wifite"))
        self.assertFalse(_is_tool_package("airgeddon"))
        self.assertFalse(_is_tool_package("johnny"))
        self.assertFalse(_is_tool_package("mimikatz"))
        self.assertFalse(_is_tool_package("shellter"))
        self.assertFalse(_is_tool_package("armitage"))
        self.assertFalse(_is_tool_package("bloodhound"))
        self.assertFalse(_is_tool_package("bloodhound.py"))
        self.assertFalse(_is_tool_package("bloodhound-ce-python"))
    def test_only_explicitly_reviewed_packages_enter_offensive_catalogue(self):
        self.assertTrue(_has_offensive_purpose("sqlmap", "A general utility"))
        self.assertTrue(_has_offensive_purpose("nuclei", "A general utility"))
        self.assertFalse(_has_offensive_purpose("mystery-sql-tool", "Automatic SQL injection testing tool"))
        self.assertFalse(_has_offensive_purpose("spiderfoot", "OSINT information gathering tool"))
        self.assertFalse(_has_offensive_purpose("mystery-net-tool", "A general network administration utility"))
        self.assertFalse(_has_offensive_purpose("gvm", "Vulnerability management platform"))
        self.assertFalse(_has_offensive_purpose("mystery-scanner", ""))

    def test_all_imported_groups_are_offensive_testing_groups(self):
        self.assertIn("kali-tools-exploitation", KALI_GROUPS)
        self.assertNotIn("kali-tools-forensics", KALI_GROUPS)
        self.assertNotIn("kali-tools-protect", KALI_GROUPS)

    def test_refresh_requires_confirmation(self):
        runner = Mock()
        catalog = KaliPackageCatalog(run=runner)
        with self.assertRaises(PermissionError):
            catalog.refresh_indexes(confirmed=False)
        runner.assert_not_called()

    def test_refresh_runs_apt_update_in_kali_without_shell(self):
        runner = Mock(return_value=subprocess.CompletedProcess([], 0, "updated", ""))
        catalog = KaliPackageCatalog(run=runner)
        catalog.refresh_indexes(confirmed=True)
        args, kwargs = runner.call_args
        self.assertEqual(args[0], [
            "wsl.exe", "--distribution", "kali-linux", "--",
            "sudo", "-n", "apt-get", "update",
        ])
        self.assertFalse(kwargs.get("shell", False))

    def test_discovery_reads_all_group_dependencies_and_package_descriptions(self):
        def run(args, **kwargs):
            if "apt-cache" in args and "depends" in args:
                group = args[-1]
                package = "nmap" if group == "kali-tools-information-gathering" else "metasploit-framework"
                extras = "\n  Depends: mystery-net-tool" if group == "kali-tools-information-gathering" else ""
                return subprocess.CompletedProcess(args, 0, f"{group}\n  Depends: {package}{extras}\n", "")
            if "apt-cache" in args and "show" in args:
                packages = [
                    package for package in args[args.index("show") + 1:]
                    if package in {"nmap", "metasploit-framework", "mystery-net-tool"}
                ]
                output = "\n\n".join(
                    (
                        f"Package: {package}\nVersion: 1.2.3\n"
                        f"Description: {'A general network administration utility' if package == 'mystery-net-tool' else package + ' summary'}\n"
                        f"Homepage: https://example.org/{package}"
                    )
                    for package in packages
                )
                return subprocess.CompletedProcess(args, 0, output, "")
            return subprocess.CompletedProcess(args, 1, "", "unexpected")

        catalog = KaliPackageCatalog(run=run)
        tools = catalog.discover()
        self.assertEqual({tool.package for tool in tools}, {"nmap", "metasploit-framework"})
        self.assertEqual({tool.tier for tool in tools}, {"standard", "pro_max"})
        self.assertTrue(all(tool.version == "1.2.3" for tool in tools))
        self.assertTrue(all(tool.homepage.startswith("https://example.org/") for tool in tools))
        self.assertEqual(catalog._approved_packages, {"nmap", "metasploit-framework"})
        self.assertNotIn("mystery-net-tool", {tool.package for tool in tools})

    def test_discovery_includes_reviewed_extra_packages_and_top10_members(self):
        top10 = [
            "aircrack-ng", "burpsuite", "hydra", "john",
            "metasploit-framework", "netexec", "nmap", "responder",
            "sqlmap", "wireshark",
        ]
        extra = [
            "enum4linux-ng", "gobuster", "ffuf", "certipy-ad",
            "coercer", "impacket-scripts", "evil-winrm", "adaptixc2",
            "bloodyad", "subfinder", "amass", "nuclei", "katana",
            "arjun", "dalfox", "zaproxy", "reaver", "ghidra",
            "afl++", "penelope",
        ]

        def run(args, **kwargs):
            if "apt-cache" in args and "depends" in args:
                group = args[-1]
                packages = top10 if group == "kali-tools-top10" else (
                    ["masscan", "nuclei"] if group == "kali-tools-information-gathering" else
                    ["mitmproxy", "bettercap"] if group == "kali-tools-sniffing-spoofing" else []
                )
                if packages:
                    output = "\n".join(f"  Depends: {package}" for package in packages)
                    return subprocess.CompletedProcess(args, 0, f"{group}\n{output}\n", "")
                return subprocess.CompletedProcess(args, 1, "", "not present")
            if "apt-cache" in args and "show" in args:
                packages = args[args.index("show") + 1:]
                output = "\n\n".join(
                    f"Package: {package}\nVersion: 1.0\nDescription: reviewed package\nHomepage: https://example.org/{package}"
                    for package in packages
                )
                return subprocess.CompletedProcess(args, 0, output, "")
            return subprocess.CompletedProcess(args, 1, "", "unexpected")

        catalog = KaliPackageCatalog(run=run)
        tools = catalog.discover()
        by_package = {tool.package: tool for tool in tools}
        for package in extra + [p for p in top10 if p != "wireshark"] + ["masscan", "mitmproxy", "bettercap"]:
            self.assertIn(package, by_package)
        self.assertNotIn("wireshark", by_package)
        self.assertEqual(by_package["masscan"].tier, "pro")
        self.assertEqual(by_package["mitmproxy"].tier, "pro")
        self.assertEqual(by_package["bettercap"].tier, "pro")
        self.assertEqual(by_package["responder"].tier, "pro_max")
        self.assertEqual(by_package["metasploit-framework"].tier, "pro_max")
        self.assertEqual(by_package["netexec"].tier, "pro_max")
        self.assertEqual(by_package["certipy-ad"].tier, "pro_max")
        self.assertEqual(by_package["nmap"].tier, "standard")
        self.assertEqual(by_package["gobuster"].tier, "standard")
        self.assertEqual(by_package["ffuf"].tier, "standard")
        self.assertEqual(by_package["subfinder"].tier, "standard")
        self.assertEqual(by_package["amass"].tier, "pro")
        self.assertEqual(by_package["nuclei"].tier, "pro")
        self.assertEqual(by_package["katana"].tier, "pro")
        self.assertEqual(by_package["arjun"].tier, "pro")
        self.assertEqual(by_package["dalfox"].tier, "pro")
        self.assertEqual(by_package["zaproxy"].tier, "pro")
        self.assertEqual(by_package["reaver"].tier, "pro")
        self.assertEqual(by_package["ghidra"].tier, "pro_max")
        self.assertEqual(by_package["afl++"].tier, "pro_max")
        self.assertEqual(by_package["penelope"].tier, "pro_max")

    def test_discovery_fails_if_no_kali_groups_resolve(self):
        runner = Mock(return_value=subprocess.CompletedProcess([], 100, "", "missing"))
        with self.assertRaises(KaliCatalogError):
            KaliPackageCatalog(run=runner).discover()

    def test_single_install_requires_confirmation_and_valid_package(self):
        catalog = KaliPackageCatalog()
        with self.assertRaises(PermissionError):
            catalog.install_args("nmap", confirmed=False)
        with self.assertRaises(ValueError):
            catalog.install_args("libc6", confirmed=True)
        with self.assertRaises(ValueError):
            catalog.install_args("nmap", confirmed=True)
        catalog._approved_packages = {"nmap"}
        install_args = catalog.install_args("nmap", confirmed=True)
        self.assertEqual(
            install_args,
            [
                "wsl.exe", "--distribution", "kali-linux", "--",
                "sudo", "apt-get", "install", "--yes",
                "--no-install-recommends", "nmap",
            ],
        )
        self.assertNotIn("--download-only", install_args)
        download_args = catalog.download_args("nmap", confirmed=True)
        self.assertIn("--download-only", download_args)
        self.assertNotEqual(install_args, download_args)
        with self.assertRaises(ValueError):
            catalog.install_args("apache2", confirmed=True)

    def test_install_command_handoff_is_separate_from_package_download(self):
        catalog = KaliPackageCatalog()
        catalog._approved_packages = {"nmap"}
        install_args = catalog.install_args("nmap", confirmed=True)
        download_args = catalog.download_args("nmap", confirmed=True)

        # The install handoff must invoke APT's install operation directly.
        # This test only constructs arguments; it never starts WSL or APT.
        self.assertEqual(install_args[0:4], ["wsl.exe", "--distribution", "kali-linux", "--"])
        self.assertEqual(install_args[4:7], ["sudo", "apt-get", "install"])
        self.assertIn("--yes", install_args)
        self.assertIn("--no-install-recommends", install_args)
        self.assertNotIn("--download-only", install_args)
        self.assertIn("--download-only", download_args)

    def test_adaptixc2_install_and_download_include_openssl(self):
        catalog = KaliPackageCatalog()
        catalog._approved_packages = {"adaptixc2"}
        self.assertEqual(catalog._installation_packages(["adaptixc2"]), ["openssl", "adaptixc2"])
        self.assertEqual(catalog.install_args("adaptixc2", confirmed=True)[-2:], ["openssl", "adaptixc2"])
        self.assertEqual(catalog.download_args("adaptixc2", confirmed=True)[-2:], ["openssl", "adaptixc2"])
        self.assertEqual(catalog.install_many_args(["adaptixc2"], confirmed=True)[-2:], ["openssl", "adaptixc2"])

    def test_regular_package_does_not_receive_adaptixc2_prerequisite(self):
        catalog = KaliPackageCatalog()
        catalog._approved_packages = {"nmap"}
        self.assertEqual(catalog._installation_packages(["nmap"]), ["nmap"])
        self.assertNotIn("openssl", catalog.install_args("nmap", confirmed=True))

    def test_bulk_install_deduplicates_and_validates_selection(self):
        catalog = KaliPackageCatalog()
        catalog._approved_packages = {"nmap", "sqlmap"}
        args = catalog.install_many_args(["nmap", "sqlmap", "nmap"], confirmed=True)
        self.assertEqual(args[-2:], ["nmap", "sqlmap"])
        with self.assertRaises(ValueError):
            catalog.install_many_args([], confirmed=True)
        with self.assertRaises(ValueError):
            catalog.install_many_args(["nmap", "libc6"], confirmed=True)
        with self.assertRaises(ValueError):
            catalog.install_many_args(["nmap", "apache2"], confirmed=True)


    def test_single_download_requires_confirmation(self):
        catalog = KaliPackageCatalog()
        with self.assertRaises(PermissionError):
            catalog.download_args('nmap', confirmed=False)
        with self.assertRaises(ValueError):
            catalog.download_args('nmap', confirmed=True)
        catalog._approved_packages = {"nmap"}
        args = catalog.download_args('nmap', confirmed=True)
        self.assertIn('--download-only', args)
        with self.assertRaises(ValueError):
            catalog.download_args('apache2', confirmed=True)
        self.assertEqual(args[-1], 'nmap')

    def test_bulk_download_uses_discovered_package_selection(self):
        catalog = KaliPackageCatalog()
        with self.assertRaises(PermissionError):
            catalog.download_all_args(["nmap"], confirmed=False)
        catalog._approved_packages = {"nmap", "sqlmap"}
        args = catalog.download_all_args(["sqlmap", "nmap", "nmap"], confirmed=True)
        self.assertIn("--download-only", args)
        self.assertEqual(args[-2:], ["nmap", "sqlmap"])
        with self.assertRaises(ValueError):
            catalog.download_all_args([], confirmed=True)
        with self.assertRaises(ValueError):
            catalog.download_all_args(["nmap", "apache2"], confirmed=True)
    def test_installed_package_inventory_parses_dpkg_status(self):
        runner = Mock(return_value=subprocess.CompletedProcess([], 0, "nmap\tinstalled\nsqlmap\tinstalled\n", ""))
        installed = KaliPackageCatalog(run=runner).installed_packages()
        self.assertEqual(installed, {"nmap", "sqlmap"})
        self.assertIn("dpkg-query", runner.call_args[0][0])

    def test_install_simulation_checks_dependencies_without_root_or_shell(self):
        runner = Mock(return_value=subprocess.CompletedProcess([], 0, "Inst nmap", ""))
        catalog = KaliPackageCatalog(run=runner)
        catalog._approved_packages = {"nmap"}
        result = catalog.simulate_install(["nmap"])
        self.assertEqual(result.returncode, 0)
        args, kwargs = runner.call_args
        self.assertIn("--simulate", args[0])
        self.assertFalse(kwargs.get("shell", False))
    def test_verification_uses_read_only_apt_checks_and_safe_version_probe(self):
        runner = Mock(side_effect=[
            subprocess.CompletedProcess([], 0, "nmap:\n  Installed: 7.95\n  Candidate: 7.95\n", ""),
            subprocess.CompletedProcess([], 0, "Inst nmap (7.95 Kali: rolling)", ""),
            subprocess.CompletedProcess([], 0, "installed\t7.95", ""),
            subprocess.CompletedProcess([], 0, "Nmap version 7.95", ""),
        ])
        catalog = KaliPackageCatalog(run=runner)
        catalog._approved_packages = {"nmap"}

        result = catalog.verify_package("nmap")

        self.assertEqual(result["metadata_status"], "passed")
        self.assertEqual(result["candidate_version"], "7.95")
        self.assertEqual(result["simulation_status"], "passed")
        self.assertEqual(result["installed_status"], "passed")
        self.assertEqual(result["installed_version"], "7.95")
        self.assertEqual(result["probe_status"], "passed")
        self.assertEqual(result["functional_test_status"], "not_run")
        calls = [call.args[0][-2:] for call in runner.call_args_list]
        self.assertEqual(calls[-1], ["nmap", "--version"])
        self.assertIn("--simulate", runner.call_args_list[1].args[0])
        self.assertEqual(runner.call_args_list[0].args[0][-2:], ["policy", "nmap"])
        self.assertEqual(runner.call_args_list[2].args[0][-1], "nmap")
        self.assertEqual(len(runner.call_args_list), 4)

    def test_adaptixc2_verification_simulates_openssl_prerequisite(self):
        runner = Mock(side_effect=[
            subprocess.CompletedProcess([], 0, "adaptixc2:\n  Candidate: 1.1\n", ""),
            subprocess.CompletedProcess([], 0, "Inst openssl\nInst adaptixc2", ""),
            subprocess.CompletedProcess([], 1, "", "not installed"),
        ])
        catalog = KaliPackageCatalog(run=runner)
        catalog._approved_packages = {"adaptixc2"}
        result = catalog.verify_package("adaptixc2")
        self.assertEqual(result["extra_install_dependencies"], ["openssl"])
        self.assertIn("openssl", runner.call_args_list[1].args[0])

    def test_verification_marks_missing_package_as_not_installed(self):
        runner = Mock(side_effect=[
            subprocess.CompletedProcess([], 0, "nmap:\n  Candidate: 7.95\n", ""),
            subprocess.CompletedProcess([], 0, "Inst nmap (7.95 Kali: rolling)", ""),
            subprocess.CompletedProcess([], 1, "", "no packages found"),
        ])
        catalog = KaliPackageCatalog(run=runner)
        catalog._approved_packages = {"nmap"}
        result = catalog.verify_package("nmap")
        self.assertEqual(result["metadata_status"], "passed")
        self.assertEqual(result["simulation_status"], "passed")
        self.assertEqual(result["installed_status"], "not_installed")
        self.assertEqual(result["probe_status"], "not_run")
        self.assertEqual(len(runner.call_args_list), 3)

    def test_verification_requires_latest_catalogue_discovery(self):
        with self.assertRaises(ValueError):
            KaliPackageCatalog().verify_package("nmap")

    def test_desktop_probe_commands_do_not_use_plain_version_subcommand(self):
        for package, probes in KALI_SAFE_PROBES.items():
            for command, _codes in probes:
                with self.subTest(package=package):
                    self.assertNotEqual(command[-1], "version")
        self.assertEqual(KALI_SAFE_PROBES["dalfox"][0][0], ("dalfox", "--version"))
        self.assertNotIn("amass", KALI_SAFE_PROBES)
        self.assertIn("Libpostal", KALI_MANUAL_PROBE_REASONS["amass"])
        self.assertEqual(KALI_SAFE_PROBES["afl++"][0][0], ("afl-fuzz", "-h"))

    def test_nonzero_desktop_probe_results_require_package_specific_markers(self):
        samples = {
            "afl++": "afl-fuzz Required parameters:",
            "hydra": "Hydra v9.9 Syntax:",
            "masscan": "Masscan version 1.3.2",
            "reaver": "Reaver v1.6.6 Required Arguments:",
            "netexec": "usage: nxc Version : 1.5.1",
        }
        for package, output in samples.items():
            with self.subTest(package=package):
                self.assertTrue(all(marker in output for marker in KALI_PROBE_SUCCESS_MARKERS[package]))

    def test_reviewed_package_tiers_and_verification_probes_are_consistent(self):
        self.assertEqual(set(KALI_PACKAGE_TIERS), _OFFENSIVE_PACKAGE_ALLOWLIST)
        self.assertEqual(len(KALI_PACKAGE_TIERS), 42)
        self.assertTrue(set(KALI_SAFE_PROBES).issubset(KALI_PACKAGE_TIERS))

    def test_refresh_command_is_interactive(self):
        args = KaliPackageCatalog().refresh_args()
        self.assertEqual(args[-3:], ['sudo', 'apt-get', 'update'])


if __name__ == "__main__":
    unittest.main()
