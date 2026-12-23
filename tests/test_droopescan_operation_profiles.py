"""Regression tests for Droopescan's focused CMS checks and concurrency options."""

import unittest
from types import SimpleNamespace
from unittest.mock import patch

from parser.dictionary import parse
from engine.adapters import droopescan_adapter


class DroopescanParserTests(unittest.TestCase):
    def test_focused_scan_types(self):
        cases = (
            ("check example.com for drupal plugins only", {"enumerate": ["plugins"]}),
            ("check example.com for drupal themes only", {"enumerate": ["themes"]}),
            ("check example.com for drupal versions only", {"enumerate": ["versions"]}),
            ("check example.com for interesting drupal urls only", {"enumerate": ["interesting_urls"]}),
            ("check example.com for drupal plugins with 2 threads", {"enumerate": ["plugins"], "threads": 2}),
        )
        for phrase, expected in cases:
            with self.subTest(phrase=phrase):
                intent = parse(phrase)
                self.assertEqual(intent.tool, "drupal_scan")
                self.assertEqual(intent.extra, expected)
                self.assertEqual(intent.risk, "active")


class DroopescanAdapterTests(unittest.TestCase):
    @staticmethod
    def process():
        return SimpleNamespace(
            returncode=0,
            stdout="[+] Possible version(s): 10.2\n[+] Plugins found: views\n[+] Themes found: claro",
            stderr="",
        )

    def test_default_command_remains_unchanged(self):
        with patch.object(droopescan_adapter, "check_binary", return_value=True), patch.object(
            droopescan_adapter, "run", return_value=self.process()
        ) as run:
            result = droopescan_adapter.scan("example.com")
        self.assertTrue(result.ok)
        self.assertEqual(run.call_args.args[0], [
            "droopescan", "scan", "drupal", "-u", "https://example.com"
        ])
        self.assertEqual(run.call_args.kwargs["timeout"], 90)

    def test_selected_enumeration_and_thread_options(self):
        with patch.object(droopescan_adapter, "check_binary", return_value=True), patch.object(
            droopescan_adapter, "run", return_value=self.process()
        ) as run:
            result = droopescan_adapter.scan(
                "example.com",
                options={"enumerate": ["plugins", "themes"], "threads": 2},
            )
        self.assertTrue(result.ok)
        self.assertEqual(run.call_args.args[0], [
            "droopescan", "scan", "drupal", "-u", "https://example.com",
            "-e", "p,t", "-t", "2",
        ])
        self.assertEqual(run.call_args.kwargs["timeout"], 150)

    def test_invalid_enumeration_and_thread_values_are_rejected(self):
        with patch.object(droopescan_adapter, "check_binary", return_value=True), patch.object(
            droopescan_adapter, "run"
        ) as run:
            unsafe = droopescan_adapter.scan("example.com", options={"enumerate": ["--help"]})
            too_many = droopescan_adapter.scan("example.com", options={"threads": 20})
        self.assertFalse(unsafe.ok)
        self.assertFalse(too_many.ok)
        run.assert_not_called()


if __name__ == "__main__":
    unittest.main()
