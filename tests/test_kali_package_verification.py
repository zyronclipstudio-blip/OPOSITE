"""Unit tests for the Kali package verification runner."""
import unittest

from engine.kali_catalog import _OFFENSIVE_PACKAGE_ALLOWLIST
from scripts.verify_kali_packages import (
    NO_HEADLESS_PROBE,
    SAFE_PROBES,
    PROBE_NONZERO_POLICIES,
    INSTALL_EXTRA_DEPENDENCIES,
    install_package_set,
    TOOL_TIERS,
    candidate_version,
    partition_packages,
    probe_succeeded,
    validate_catalogue,
)


class KaliPackageVerificationTests(unittest.TestCase):
    def test_verifier_matches_exact_reviewed_catalogue(self):
        validate_catalogue()
        self.assertEqual(set(TOOL_TIERS), set(_OFFENSIVE_PACKAGE_ALLOWLIST))
        self.assertEqual(len(TOOL_TIERS), 42)

    def test_each_package_has_exactly_one_probe_policy(self):
        self.assertEqual(set(SAFE_PROBES) | set(NO_HEADLESS_PROBE), set(TOOL_TIERS))
        self.assertFalse(set(SAFE_PROBES) & set(NO_HEADLESS_PROBE))
        self.assertTrue(all(reason for reason in NO_HEADLESS_PROBE.values()))

    def test_all_cli_probes_are_help_or_version_only(self):
        allowed = {"--version", "-version", "-Version", "--help", "-h", "-V", "-v", "--list=build-info"}
        for package, command in SAFE_PROBES.items():
            with self.subTest(package=package):
                self.assertEqual(len(command), 2)
                self.assertIn(command[1], allowed)

    def test_batches_cover_every_package_once(self):
        batches = [partition_packages(index, 6) for index in range(6)]
        flattened = [package for batch in batches for package in batch]
        self.assertEqual(len(flattened), 42)
        self.assertEqual(set(flattened), set(TOOL_TIERS))
        self.assertEqual(len(flattened), len(set(flattened)))
        self.assertTrue(all(len(batch) == 7 for batch in batches))

    def test_probes_do_not_use_ambiguous_plain_version_subcommand(self):
        self.assertNotIn("version", [command[1] for command in SAFE_PROBES.values()])
        self.assertEqual(SAFE_PROBES["dalfox"], ("dalfox", "--version"))
        self.assertNotIn("amass", SAFE_PROBES)
        self.assertIn("Libpostal", NO_HEADLESS_PROBE["amass"])
        self.assertEqual(SAFE_PROBES["gobuster"], ("gobuster", "--version"))

    def test_commands_match_kali_documentation_and_tty_restrictions(self):
        self.assertEqual(SAFE_PROBES["certipy-ad"], ("certipy-ad", "-h"))
        self.assertEqual(SAFE_PROBES["coercer"], ("coercer", "-h"))
        self.assertEqual(SAFE_PROBES["responder"], ("responder", "-h"))
        self.assertEqual(SAFE_PROBES["bloodyad"], ("bloodyad", "-h"))
        self.assertIn("penelope", NO_HEADLESS_PROBE)

    def test_nonzero_exit_codes_need_matching_help_or_version_text(self):
        samples = {
            "afl++": (1, "afl-fuzz Required parameters:"),
            "hydra": (255, "Hydra v9.9 Syntax:"),
            "masscan": (1, "Masscan version 1.3.2"),
            "reaver": (1, "Reaver v1.6.6 Required Arguments:"),
            "netexec": (1, "usage: nxc Version : 1.5.1"),
        }
        for package, (code, output) in samples.items():
            with self.subTest(package=package):
                self.assertTrue(probe_succeeded(package, code, output))
                self.assertFalse(probe_succeeded(package, code, "unrelated error"))
                self.assertFalse(probe_succeeded(package, 97, output))
        self.assertFalse(probe_succeeded("dalfox", 2, "Dalfox v3.4.0"))

    def test_adaptixc2_uses_explicit_openssl_install_prerequisite(self):
        self.assertEqual(INSTALL_EXTRA_DEPENDENCIES, {"adaptixc2": ("openssl",)})
        self.assertEqual(install_package_set("adaptixc2"), ["openssl", "adaptixc2"])
        self.assertEqual(install_package_set("nmap"), ["nmap"])
        with self.assertRaises(ValueError):
            install_package_set("openssl")

    def test_candidate_version_parser(self):
        self.assertEqual(candidate_version("foo\n  Candidate: 1.2.3\n"), "1.2.3")
        self.assertEqual(candidate_version("foo\n  Candidate: (none)\n"), "")
        self.assertEqual(candidate_version(""), "")


if __name__ == "__main__":
    unittest.main()
