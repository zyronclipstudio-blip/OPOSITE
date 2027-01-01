"""Unit tests for the Kali package verification runner."""
import unittest

from engine.kali_catalog import _OFFENSIVE_PACKAGE_ALLOWLIST
from scripts.verify_kali_packages import (
    NO_HEADLESS_PROBE,
    SAFE_PROBES,
    TOOL_TIERS,
    candidate_version,
    partition_packages,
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
        allowed = {"--version", "-version", "-Version", "--help", "-h", "-V", "-v", "version", "--list=build-info"}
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

    def test_candidate_version_parser(self):
        self.assertEqual(candidate_version("foo\n  Candidate: 1.2.3\n"), "1.2.3")
        self.assertEqual(candidate_version("foo\n  Candidate: (none)\n"), "")
        self.assertEqual(candidate_version(""), "")


if __name__ == "__main__":
    unittest.main()
