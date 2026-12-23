"""Regression tests for gau source selection and result filtering profiles."""

import unittest
from types import SimpleNamespace
from unittest.mock import patch

from parser.dictionary import parse
from engine.adapters import gau_adapter


class GauParserTests(unittest.TestCase):
    def test_archive_provider_selection(self):
        cases = (
            ("collect archived urls for example.com from wayback only", ["wayback"]),
            ("collect archived urls for example.com from commoncrawl only", ["commoncrawl"]),
            ("collect archived urls for example.com from wayback and commoncrawl", ["wayback", "commoncrawl"]),
        )
        for phrase, expected in cases:
            with self.subTest(phrase=phrase):
                intent = parse(phrase)
                self.assertEqual(intent.tool, "archive_url_scan")
                self.assertEqual(intent.extra, {"providers": expected})

    def test_url_filters_and_worker_limit(self):
        cases = (
            ("collect archived urls for example.com and collapse query parameters", {"collapse_parameters": True}),
            ("collect archived urls for example.com without subdomains", {"include_subdomains": False}),
            ("collect archived urls for example.com and skip static files", {"blacklist_profile": "static"}),
            ("collect archived urls for example.com using 3 workers", {"threads": 3}),
        )
        for phrase, expected in cases:
            with self.subTest(phrase=phrase):
                intent = parse(phrase)
                self.assertEqual(intent.tool, "archive_url_scan")
                self.assertEqual(intent.extra, expected)


class GauAdapterTests(unittest.TestCase):
    @staticmethod
    def process():
        return SimpleNamespace(returncode=0, stdout="https://example.com/admin\n", stderr="")

    def test_default_command_is_unchanged(self):
        with patch.object(gau_adapter, "check_binary", return_value=True), patch.object(
            gau_adapter, "run", return_value=self.process()
        ) as run:
            result = gau_adapter.scan("example.com")
        self.assertTrue(result.ok)
        self.assertEqual(run.call_args.args[0], ["gau", "--subs", "example.com"])
        self.assertEqual(run.call_args.kwargs["timeout"], 90)

    def test_custom_providers_and_filters_are_allowlisted(self):
        with patch.object(gau_adapter, "check_binary", return_value=True), patch.object(
            gau_adapter, "run", return_value=self.process()
        ) as run:
            result = gau_adapter.scan(
                "example.com",
                options={
                    "providers": ["wayback", "commoncrawl"],
                    "blacklist_profile": "static",
                    "collapse_parameters": True,
                    "include_subdomains": False,
                    "threads": 3,
                },
            )
        self.assertTrue(result.ok)
        self.assertEqual(
            run.call_args.args[0],
            [
                "gau", "--providers", "wayback,commoncrawl",
                "--blacklist", "jpg,jpeg,png,gif,webp,ico,css,woff,woff2,ttf,svg",
                "--fp", "--threads", "3", "example.com",
            ],
        )
        self.assertEqual(run.call_args.kwargs["timeout"], 120)

    def test_invalid_provider_or_arbitrary_thread_values_are_rejected(self):
        with patch.object(gau_adapter, "check_binary", return_value=True), patch.object(
            gau_adapter, "run"
        ) as run:
            provider = gau_adapter.scan("example.com", options={"providers": ["--help"]})
            threads = gau_adapter.scan("example.com", options={"threads": 100})
        self.assertFalse(provider.ok)
        self.assertFalse(threads.ok)
        run.assert_not_called()


if __name__ == "__main__":
    unittest.main()
