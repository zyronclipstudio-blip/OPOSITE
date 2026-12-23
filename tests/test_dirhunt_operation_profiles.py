"""Regression tests for Dirhunt's bounded directory-search controls."""

import unittest
from types import SimpleNamespace
from unittest.mock import patch

from parser.dictionary import parse
from engine.adapters import dirhunt_adapter


class DirhuntParserTests(unittest.TestCase):
    def test_depth_page_limit_delay_and_hostname_scope(self):
        cases = (
            ("do a smart directory search on example.com to depth 4", {"max_depth": 4}),
            ("do a smart directory search on example.com with page limit 100", {"page_limit": 100}),
            ("do a smart directory search on example.com with 2 second delay", {"delay_seconds": 2}),
            ("do a smart directory search on example.com without following subdomains", {"same_site_only": True}),
        )
        for phrase, expected in cases:
            with self.subTest(phrase=phrase):
                intent = parse(phrase)
                self.assertEqual(intent.tool, "smart_directory_scan")
                self.assertEqual(intent.extra, expected)

        self.assertIsNone(parse("do a smart directory search on example.com with page limit 9999"))


class DirhuntAdapterTests(unittest.TestCase):
    @staticmethod
    def process():
        return SimpleNamespace(returncode=0, stdout="https://example.com/admin", stderr="")

    def test_default_command_is_unchanged(self):
        with patch.object(dirhunt_adapter, "check_binary", return_value=True), patch.object(
            dirhunt_adapter, "run", return_value=self.process()
        ) as run:
            result = dirhunt_adapter.scan("example.com")
        self.assertTrue(result.ok)
        self.assertEqual(run.call_args.args[0], ["dirhunt", "https://example.com"])
        self.assertEqual(run.call_args.kwargs["timeout"], 90)

    def test_custom_options_translate_to_bounded_flags(self):
        with patch.object(dirhunt_adapter, "check_binary", return_value=True), patch.object(
            dirhunt_adapter, "run", return_value=self.process()
        ) as run:
            result = dirhunt_adapter.scan(
                "example.com",
                options={
                    "max_depth": 4,
                    "page_limit": 100,
                    "delay_seconds": 2,
                    "same_site_only": True,
                },
            )
        self.assertTrue(result.ok)
        self.assertEqual(
            run.call_args.args[0],
            [
                "dirhunt", "https://example.com",
                "--max-depth", "4", "--limit", "100",
                "--delay", "2", "--not-follow-subdomains",
            ],
        )
        self.assertEqual(run.call_args.kwargs["timeout"], 90 + 4 * 20 + 100 // 10)

    def test_unsafe_or_unbounded_values_are_rejected(self):
        with patch.object(dirhunt_adapter, "check_binary", return_value=True), patch.object(
            dirhunt_adapter, "run"
        ) as run:
            depth = dirhunt_adapter.scan("example.com", options={"max_depth": 99})
            limit = dirhunt_adapter.scan("example.com", options={"page_limit": 10000})
            delay = dirhunt_adapter.scan("example.com", options={"delay_seconds": -1})
        self.assertFalse(depth.ok)
        self.assertFalse(limit.ok)
        self.assertFalse(delay.ok)
        run.assert_not_called()


if __name__ == "__main__":
    unittest.main()
