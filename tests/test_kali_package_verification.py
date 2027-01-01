"""Tests for isolated Kali package install verification."""
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import Mock

from engine.kali_catalog import KALI_PACKAGE_TIERS, _OFFENSIVE_PACKAGE_ALLOWLIST
from scripts.verify_kali_packages import (
    HELP_PROBES, PROBE_SKIP_REASONS, build_package_script,
    parse_package_output, verify_package,
)


class KaliPackageVerificationTests(unittest.TestCase):
    def test_verification_tiers_match_the_exact_reviewed_allowlist(self):
        self.assertEqual(set(KALI_PACKAGE_TIERS), _OFFENSIVE_PACKAGE_ALLOWLIST)
        self.assertEqual(len(KALI_PACKAGE_TIERS), 42)
        self.assertEqual(
            {tier: list(KALI_PACKAGE_TIERS.values()).count(tier)
             for tier in ("standard", "pro", "pro_max")},
            {"standard": 12, "pro": 17, "pro_max": 13},
        )

    def test_probe_commands_are_non_networking_help_or_version_checks(self):
        for package, probe in HELP_PROBES.items():
            with self.subTest(package=package):
                self.assertTrue(probe.argv)
                self.assertIn(probe.argv[0], {
                    "nmap", "dnsrecon", "theHarvester", "enum4linux-ng",
                    "gobuster", "ffuf", "sqlmap", "nikto", "wpscan",
                    "whatweb", "aircrack-ng", "subfinder", "hydra", "john",
                    "hashcat", "masscan", "mitmproxy", "bettercap", "r2",
                    "jadx", "apktool", "amass", "reaver", "nuclei", "katana",
                    "arjun", "dalfox", "msfconsole", "nxc", "certipy",
                    "impacket-smbclient", "evil-winrm", "coercer",
                    "adaptixserver", "bloodyAD", "analyzeHeadless",
                    "afl-fuzz", "penelope",
                })
                self.assertFalse(any(token in probe.argv for token in ("--target", "-u", "--url")))

    def test_package_script_simulates_before_install_and_suppresses_services(self):
        script = build_package_script("nmap", HELP_PROBES["nmap"])
        self.assertLess(script.index("apt-get --simulate"), script.index("apt-get install --yes"))
        self.assertIn("policy-rc.d", script)
        self.assertIn("nmap --version", script)
        self.assertIn("OPOSITE_PROBE_OUTPUT_BEGIN", script)
        self.assertNotIn("nmap -sV", script)
        self.assertNotIn("--target", script)

    def test_package_name_with_symbols_is_shell_quoted(self):
        script = build_package_script("afl++", HELP_PROBES["afl++"])
        self.assertIn("apt-get --simulate --no-install-recommends install afl++", script)
        self.assertIn("afl-fuzz -h", script)

    def test_gui_and_listener_packages_are_installed_but_not_launched(self):
        for package in ("burpsuite", "zaproxy", "responder", "beef-xss"):
            with self.subTest(package=package):
                script = build_package_script(package, None)
                self.assertIn("apt-get install --yes", script)
                self.assertIn("OPOSITE_PROBE=SKIPPED", script)
                self.assertIn(PROBE_SKIP_REASONS[package], script)

    def test_parse_successful_install_and_expected_help_probe(self):
        output = """OPOSITE_CANDIDATE=7.95
OPOSITE_SIM_EXIT=0
OPOSITE_INSTALL_EXIT=0
OPOSITE_DPKG_EXIT=0
install ok installed|7.95
OPOSITE_PROBE_EXIT=0
OPOSITE_PROBE_ACCEPTED=0
OPOSITE_PROBE_EXPECT=Nmap version
OPOSITE_PROBE_OUTPUT_BEGIN
Nmap version 7.95
"""
        result = parse_package_output("nmap", "standard", output, 0)
        self.assertEqual(result["apt_metadata"], "passed")
        self.assertEqual(result["install_simulation"], "passed")
        self.assertEqual(result["installation"], "passed")
        self.assertEqual(result["installed_version"], "7.95")
        self.assertEqual(result["help_version_probe"], "passed")

    def test_parse_fails_when_help_probe_does_not_contain_expected_text(self):
        output = """OPOSITE_CANDIDATE=7.95
OPOSITE_SIM_EXIT=0
OPOSITE_INSTALL_EXIT=0
OPOSITE_DPKG_EXIT=0
install ok installed|7.95
OPOSITE_PROBE_EXIT=0
OPOSITE_PROBE_ACCEPTED=0
OPOSITE_PROBE_EXPECT=Nmap version
OPOSITE_PROBE_OUTPUT_BEGIN
unexpected output
"""
        result = parse_package_output("nmap", "standard", output, 0)
        self.assertEqual(result["installation"], "passed")
        self.assertEqual(result["help_version_probe"], "failed")

    def test_parse_failed_install_does_not_mark_package_installed(self):
        output = """OPOSITE_CANDIDATE=(none)
OPOSITE_SIM_EXIT=100
OPOSITE_INSTALL_EXIT=SKIPPED
OPOSITE_PROBE=SKIPPED
"""
        result = parse_package_output("nmap", "standard", output, 0)
        self.assertEqual(result["apt_metadata"], "failed")
        self.assertEqual(result["install_simulation"], "failed")
        self.assertEqual(result["installation"], "not_run")
        self.assertEqual(result["help_version_probe"], "skipped")

    def test_gui_probe_skip_does_not_fake_a_pass(self):
        output = """OPOSITE_CANDIDATE=2026.1
OPOSITE_SIM_EXIT=0
OPOSITE_INSTALL_EXIT=0
OPOSITE_DPKG_EXIT=0
install ok installed|2026.1
OPOSITE_PROBE=SKIPPED
OPOSITE_PROBE_REASON=GUI application
"""
        result = parse_package_output("burpsuite", "pro", output, 0)
        self.assertEqual(result["installation"], "passed")
        self.assertEqual(result["help_version_probe"], "skipped")

    def test_verify_package_uses_fresh_docker_container_and_shared_apt_caches(self):
        runner = Mock(return_value=subprocess.CompletedProcess(
            [], 0,
            "OPOSITE_CANDIDATE=7.95\nOPOSITE_SIM_EXIT=0\nOPOSITE_INSTALL_EXIT=0\n"
            "OPOSITE_DPKG_EXIT=0\ninstall ok installed|7.95\n"
            "OPOSITE_PROBE_EXIT=0\nOPOSITE_PROBE_ACCEPTED=0\n"
            "OPOSITE_PROBE_EXPECT=Nmap version\nOPOSITE_PROBE_OUTPUT_BEGIN\nNmap version 7.95\n",
            "",
        ))
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            lists, archives = root / "lists", root / "archives"
            lists.mkdir()
            archives.mkdir()
            result = verify_package(
                "kalilinux/kali-rolling:latest", "nmap", "standard",
                lists, archives, runner=runner,
            )
        command = runner.call_args.args[0]
        self.assertEqual(command[:3], ["docker", "run", "--rm"])
        self.assertIn(":/var/lib/apt/lists", " ".join(command))
        self.assertIn(":/var/cache/apt/archives", " ".join(command))
        self.assertEqual(result["installation"], "passed")

    def test_package_verification_never_launches_active_scans(self):
        for probe in HELP_PROBES.values():
            lowered = " ".join(probe.argv).lower()
            self.assertNotIn(" -sv", " " + lowered)
            self.assertNotIn(" --url", " " + lowered)
            self.assertNotIn(" --target", " " + lowered)


if __name__ == "__main__":
    unittest.main()
