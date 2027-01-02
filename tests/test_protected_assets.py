"""Tests for protected-asset blocking and non-public target validation."""
import os
import unittest
from unittest.mock import patch

from guardian.protected_assets import (
    command_targets_protected_asset,
    is_non_public_ip_target,
    is_protected_target,
    record_blocked_attempt,
    text_targets_protected_asset,
)


class ProtectedAssetsTests(unittest.TestCase):
    def test_brand_marker_is_case_insensitive_in_target_hostname(self):
        self.assertTrue(is_protected_target("https://OPOSITE-attacker.example/path"))

    def test_known_oposite_deployments_are_blocked(self):
        for target in (
            "https://oposite-backend-production.up.railway.app/health",
            "https://oposite-production.up.railway.app",
            "https://oposite-site.vercel.app",
        ):
            with self.subTest(target=target):
                self.assertTrue(is_protected_target(target))

    def test_configured_domain_alias_is_blocked(self):
        with patch.dict(os.environ, {"OPOSITE_PROTECTED_DOMAINS": "internal.oposite.example"}):
            self.assertTrue(is_protected_target("https://api.internal.oposite.example/path"))

    def test_configured_ip_range_is_blocked(self):
        with patch.dict(os.environ, {"OPOSITE_PROTECTED_IPS": "203.0.113.0/24"}):
            self.assertTrue(is_protected_target("https://203.0.113.25/"))

    def test_unrelated_public_host_is_not_blocked_as_oposite_infrastructure(self):
        self.assertFalse(is_protected_target("https://example.org"))

    def test_local_file_paths_are_not_mistaken_for_oposite_targets(self):
        self.assertFalse(is_protected_target("/tmp/oposite-workspace/report.json"))
        self.assertFalse(is_protected_target(r"C:\Users\Public\oposite\report.json"))

    def test_command_argument_target_protection_checks_nested_urls(self):
        self.assertTrue(command_targets_protected_asset([
            "--url=https://oposite-backend-production.up.railway.app/health"
        ]))
        self.assertFalse(command_targets_protected_asset(["--url=https://example.org"]))

    def test_stdin_target_protection_checks_embedded_urls(self):
        self.assertTrue(text_targets_protected_asset("scan https://oposite-site.vercel.app/path"))
        self.assertFalse(text_targets_protected_asset("scan https://example.org"))

    def test_non_public_ip_targets_are_blocked(self):
        for target in ("127.0.0.1", "10.0.0.1", "192.168.1.1", "169.254.1.1", "::1"):
            with self.subTest(target=target):
                self.assertTrue(is_non_public_ip_target(target))

    def test_public_ip_target_is_not_classified_as_private(self):
        self.assertFalse(is_non_public_ip_target("1.1.1.1"))

    def test_blocked_attempt_log_contains_only_a_fingerprint(self):
        with patch("guardian.protected_assets.logging.getLogger") as get_logger:
            logger = get_logger.return_value
            record_blocked_attempt("https://oposite-site.vercel.app/private", "test")
            message = logger.warning.call_args.args[0] + " " + " ".join(
                str(value) for value in logger.warning.call_args.args[1:]
            )
            self.assertIn("target_fingerprint", message)
            self.assertNotIn("oposite-site.vercel.app", message)
            self.assertNotIn("/private", message)


if __name__ == "__main__":
    unittest.main()
