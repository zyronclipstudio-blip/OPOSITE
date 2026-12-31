"""Offline command-contract tests for passive reconnaissance adapters.

Subprocesses are mocked. Tests do not query public DNS, archives, social sites,
email services, or OOB infrastructure.
"""

import subprocess
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from engine import registry
from engine.adapters import (
    amass_adapter,
    cloudfail_adapter,
    gau_adapter,
    holehe_adapter,
    interactsh_adapter,
    sherlock_adapter,
    subfinder_adapter,
    subzy_adapter,
    waybackurls_adapter,
)


class PassiveSubdomainAdapterTests(unittest.TestCase):
    def test_amass_uses_passive_mode_and_bounded_timeout(self):
        with (
            patch.object(amass_adapter, "check_binary", return_value=True),
            patch.object(
                amass_adapter, "run",
                return_value=SimpleNamespace(
                    returncode=0, stdout="api.example.com\nstaging.example.com\n", stderr=""
                ),
            ) as run,
        ):
            result = amass_adapter.scan(
                "example.com", {"show_sources": True, "timeout_minutes": 2}
            )

        run.assert_called_once_with(
            [
                "amass", "enum", "-passive", "-src", "-timeout", "2",
                "-d", "example.com",
            ],
            timeout=180,
        )
        self.assertTrue(result.ok)
        self.assertEqual(
            result.findings, ["api.example.com", "staging.example.com"]
        )
        self.assertIs(registry._REGISTRY["deep_subdomain_scan"], amass_adapter.scan)

    def test_amass_rejects_unbounded_or_invalid_options(self):
        with (
            patch.object(amass_adapter, "check_binary", return_value=True),
            patch.object(amass_adapter, "run") as run,
        ):
            invalid = amass_adapter.scan("example.com", {"timeout_minutes": 30})

        self.assertFalse(invalid.ok)
        self.assertIn("between 2 and 5 minutes", invalid.error)
        run.assert_not_called()

    def test_subfinder_limits_recursion_and_source_profile(self):
        with (
            patch.object(subfinder_adapter, "check_binary", return_value=True),
            patch.object(
                subfinder_adapter, "run",
                return_value=SimpleNamespace(
                    returncode=0, stdout="api.example.com\n", stderr=""
                ),
            ) as run,
        ):
            result = subfinder_adapter.scan(
                "example.com", {"recursive": True, "all_sources": True}
            )

        run.assert_called_once_with(
            ["subfinder", "-d", "example.com", "-silent", "-recursive", "-all"],
            timeout=240,
        )
        self.assertTrue(result.ok)
        self.assertEqual(result.findings, ["api.example.com"])
        self.assertIs(registry._REGISTRY["subdomain_scan"], subfinder_adapter.scan)


class ArchiveAndTakeoverAdapterTests(unittest.TestCase):
    def test_subzy_runs_only_the_requested_domain(self):
        with (
            patch.object(subzy_adapter, "check_binary", return_value=True),
            patch.object(
                subzy_adapter, "run",
                return_value=SimpleNamespace(
                    returncode=0,
                    stdout="api.example.com [Not Vulnerable]\nshop.example.com [Vulnerable]\n",
                    stderr="",
                ),
            ) as run,
        ):
            result = subzy_adapter.scan("example.com")

        run.assert_called_once_with(
            ["subzy", "run", "--target", "example.com"], timeout=90
        )
        self.assertTrue(result.ok)
        self.assertEqual(result.findings, ["api.example.com [Not Vulnerable]", "shop.example.com [Vulnerable]"])
        self.assertIs(registry._REGISTRY["takeover_scan"], subzy_adapter.scan)

    def test_waybackurls_caps_reported_findings_and_preserves_command_contract(self):
        output = "\n".join(f"https://example.com/path/{index}" for index in range(205))
        with (
            patch.object(waybackurls_adapter, "check_binary", return_value=True),
            patch.object(
                waybackurls_adapter, "run",
                return_value=SimpleNamespace(returncode=0, stdout=output, stderr=""),
            ) as run,
        ):
            result = waybackurls_adapter.scan("example.com")

        run.assert_called_once_with(["waybackurls", "example.com"], timeout=90)
        self.assertTrue(result.ok)
        self.assertEqual(len(result.findings), 200)
        self.assertIs(registry._REGISTRY["history_scan"], waybackurls_adapter.scan)

    def test_gau_validates_provider_profile_and_applies_bounded_options(self):
        options = {
            "providers": ["wayback", "commoncrawl", "otx"],
            "blacklist_profile": "static",
            "collapse_parameters": True,
            "include_subdomains": False,
            "threads": 2,
        }
        with (
            patch.object(gau_adapter, "check_binary", return_value=True),
            patch.object(
                gau_adapter, "run",
                return_value=SimpleNamespace(
                    returncode=0, stdout="https://example.com/api?id=1\n", stderr=""
                ),
            ) as run,
        ):
            result = gau_adapter.scan("example.com", options)

        run.assert_called_once_with(
            [
                "gau", "--providers", "wayback,commoncrawl,otx",
                "--blacklist", "jpg,jpeg,png,gif,webp,ico,css,woff,woff2,ttf,svg",
                "--fp", "--threads", "2", "example.com",
            ],
            timeout=180,
        )
        self.assertTrue(result.ok)
        self.assertEqual(len(result.findings), 1)
        self.assertIs(registry._REGISTRY["archive_url_scan"], gau_adapter.scan)

    def test_gau_rejects_unknown_provider_before_process_access(self):
        with (
            patch.object(gau_adapter, "check_binary", return_value=True),
            patch.object(gau_adapter, "run") as run,
        ):
            result = gau_adapter.scan(
                "example.com", {"providers": ["wayback", "unknown"]}
            )

        self.assertFalse(result.ok)
        self.assertIn("Choose gau providers", result.error)
        run.assert_not_called()


class PublicFootprintAdapterTests(unittest.TestCase):
    def test_sherlock_extracts_only_found_account_lines(self):
        with (
            patch.object(sherlock_adapter, "check_binary", return_value=True),
            patch.object(
                sherlock_adapter, "run",
                return_value=SimpleNamespace(
                    returncode=0,
                    stdout="[+] GitHub: https://github.com/fixture-user\n"
                           "[-] Example: Not Found\n",
                    stderr="",
                ),
            ) as run,
        ):
            result = sherlock_adapter.scan("fixture-user")

        run.assert_called_once_with(
            ["sherlock", "fixture-user", "--print-found", "--timeout", "10"],
            timeout=60,
        )
        self.assertTrue(result.ok)
        self.assertEqual(
            result.findings, ["[+] GitHub: https://github.com/fixture-user"]
        )
        self.assertIs(registry._REGISTRY["username_scan"], sherlock_adapter.scan)

    def test_holehe_uses_only_used_mode_and_extracts_positive_results(self):
        with (
            patch.object(holehe_adapter, "check_binary", return_value=True),
            patch.object(
                holehe_adapter, "run",
                return_value=SimpleNamespace(
                    returncode=0,
                    stdout="[+] GitHub: registered\n[-] Example: not registered\n",
                    stderr="",
                ),
            ) as run,
        ):
            result = holehe_adapter.scan("fixture@example.invalid")

        run.assert_called_once_with(
            ["holehe", "fixture@example.invalid", "--only-used"], timeout=60
        )
        self.assertTrue(result.ok)
        self.assertEqual(result.findings, ["[+] GitHub: registered"])
        self.assertIs(registry._REGISTRY["email_scan"], holehe_adapter.scan)

    def test_cloudfail_reports_only_candidate_lines(self):
        with (
            patch.object(cloudfail_adapter, "check_binary", return_value=True),
            patch.object(
                cloudfail_adapter, "run",
                return_value=SimpleNamespace(
                    returncode=0,
                    stdout="Starting passive lookup\nFound origin IP: 192.0.2.20\nComplete\n",
                    stderr="",
                ),
            ) as run,
        ):
            result = cloudfail_adapter.scan("example.com")

        run.assert_called_once_with(
            ["cloudfail", "-t", "example.com"], timeout=90
        )
        self.assertTrue(result.ok)
        self.assertEqual(result.findings, ["Found origin IP: 192.0.2.20"])
        self.assertIs(registry._REGISTRY["origin_ip_scan"], cloudfail_adapter.scan)

    def test_interactsh_timeout_is_expected_and_parses_generated_url_and_event(self):
        output = (
            "fixture-token.oast.site\n"
            '{"protocol":"dns","remote-address":"192.0.2.30"}\n'
        )
        timeout = subprocess.TimeoutExpired(
            cmd="interactsh-client", timeout=45, output=output.encode("utf-8")
        )
        with (
            patch.object(interactsh_adapter, "check_binary", return_value=True),
            patch.object(interactsh_adapter, "run", side_effect=timeout) as run,
        ):
            result = interactsh_adapter.scan("authorized-test")

        run.assert_called_once_with(
            ["interactsh-client", "-json", "-poll-interval", "5", "-eviction", "1"],
            timeout=45,
        )
        self.assertTrue(result.ok)
        self.assertIn("Generated OOB URL: fixture-token.oast.site", result.findings)
        self.assertIn("Interaction received via dns from 192.0.2.30", result.findings)
        self.assertIs(registry._REGISTRY["oob_scan"], interactsh_adapter.scan)


if __name__ == "__main__":
    unittest.main()
