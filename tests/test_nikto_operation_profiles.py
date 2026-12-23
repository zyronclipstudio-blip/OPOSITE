"""Regression tests for Nikto's restricted scan-tuning profiles."""

import unittest
from types import SimpleNamespace
from unittest.mock import patch

from parser.dictionary import parse
from engine.adapters import nikto_adapter


class NiktoParserTests(unittest.TestCase):
    def test_safe_tuning_profiles(self):
        cases = (
            ("run a nikto scan on example.com using safe baseline checks", "safe_baseline"),
            ("check example.com for nikto misconfiguration only", "misconfiguration"),
            ("check example.com for nikto interesting files only", "interesting_files"),
            ("check example.com for nikto information disclosure only", "information_disclosure"),
            ("check example.com for nikto software identification only", "software_identification"),
        )
        for phrase, expected in cases:
            with self.subTest(phrase=phrase):
                intent = parse(phrase)
                self.assertEqual(intent.tool, "web_scan")
                self.assertEqual(intent.extra, {"profile": expected})
                self.assertEqual(intent.risk, "active")


class NiktoAdapterTests(unittest.TestCase):
    @staticmethod
    def process():
        return SimpleNamespace(returncode=0, stdout="+ Server: nginx\n+ /robots.txt: found", stderr="")

    def test_default_full_scan_is_unchanged(self):
        with patch.object(nikto_adapter, "check_binary", return_value=True), patch.object(
            nikto_adapter, "run", return_value=self.process()
        ) as run:
            result = nikto_adapter.scan("example.com")
        self.assertTrue(result.ok)
        self.assertEqual(
            run.call_args.args[0],
            ["nikto", "-h", "https://example.com", "-ask", "no"],
        )
        self.assertEqual(run.call_args.kwargs["timeout"], 150)

    def test_safe_baseline_maps_to_restricted_test_categories(self):
        with patch.object(nikto_adapter, "check_binary", return_value=True), patch.object(
            nikto_adapter, "run", return_value=self.process()
        ) as run:
            result = nikto_adapter.scan("example.com", options={"profile": "safe_baseline"})
        self.assertTrue(result.ok)
        self.assertEqual(
            run.call_args.args[0],
            ["nikto", "-h", "https://example.com", "-ask", "no", "-T", "123b"],
        )

    def test_single_category_profiles(self):
        cases = (
            ("interesting_files", "1"),
            ("misconfiguration", "2"),
            ("information_disclosure", "3"),
            ("software_identification", "b"),
        )
        for profile, tuning in cases:
            with self.subTest(profile=profile), patch.object(
                nikto_adapter, "check_binary", return_value=True
            ), patch.object(nikto_adapter, "run", return_value=self.process()) as run:
                result = nikto_adapter.scan("example.com", options={"profile": profile})
                self.assertTrue(result.ok)
                self.assertEqual(run.call_args.args[0][-2:], ["-T", tuning])

    def test_unapproved_or_arbitrary_categories_are_rejected(self):
        with patch.object(nikto_adapter, "check_binary", return_value=True), patch.object(
            nikto_adapter, "run"
        ) as run:
            dos = nikto_adapter.scan("example.com", options={"profile": "dos"})
            arbitrary = nikto_adapter.scan("example.com", options={"profile": "-T 68"})
        self.assertFalse(dos.ok)
        self.assertFalse(arbitrary.ok)
        run.assert_not_called()


if __name__ == "__main__":
    unittest.main()
