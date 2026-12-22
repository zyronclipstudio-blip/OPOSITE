"""Regression tests for Amass's passive attribution and bounded duration modes."""

import unittest
from types import SimpleNamespace
from unittest.mock import patch

from parser.dictionary import parse
from engine.adapters import amass_adapter


class AmassOperationParserTests(unittest.TestCase):
    def test_passive_source_attribution(self):
        intent = parse("do a deep subdomain scan for example.com and include data sources")
        self.assertEqual(intent.tool, "deep_subdomain_scan")
        self.assertEqual(intent.extra, {"show_sources": True})
        self.assertEqual(intent.risk, "passive")

    def test_bounded_passive_duration(self):
        intent = parse("do a deep subdomain scan for example.com for 5 minutes")
        self.assertEqual(intent.tool, "deep_subdomain_scan")
        self.assertEqual(intent.extra, {"timeout_minutes": 5})
        self.assertEqual(intent.risk, "passive")

        self.assertIsNone(parse("do a deep subdomain scan for example.com for 60 minutes"))


class AmassAdapterTests(unittest.TestCase):
    @staticmethod
    def process():
        return SimpleNamespace(returncode=0, stdout="www.example.com\n", stderr="")

    def test_default_passive_command_is_unchanged(self):
        with patch.object(amass_adapter, "check_binary", return_value=True), patch.object(
            amass_adapter, "run", return_value=self.process()
        ) as run:
            result = amass_adapter.scan("example.com")
        self.assertTrue(result.ok)
        self.assertEqual(
            run.call_args.args[0],
            ["amass", "enum", "-passive", "-d", "example.com"],
        )
        self.assertEqual(run.call_args.kwargs["timeout"], 180)

    def test_source_attribution_and_five_minute_window(self):
        with patch.object(amass_adapter, "check_binary", return_value=True), patch.object(
            amass_adapter, "run", return_value=self.process()
        ) as run:
            result = amass_adapter.scan(
                "example.com",
                options={"show_sources": True, "timeout_minutes": 5},
            )
        self.assertTrue(result.ok)
        self.assertEqual(
            run.call_args.args[0],
            ["amass", "enum", "-passive", "-src", "-timeout", "5", "-d", "example.com"],
        )
        self.assertEqual(run.call_args.kwargs["timeout"], 330)

    def test_amass_rejects_invalid_or_unimplemented_profiles(self):
        with patch.object(amass_adapter, "check_binary", return_value=True), patch.object(
            amass_adapter, "run"
        ) as run:
            invalid_duration = amass_adapter.scan("example.com", options={"timeout_minutes": 60})
            invalid_flag = amass_adapter.scan("example.com", options={"brute_force": True})
        self.assertFalse(invalid_duration.ok)
        self.assertFalse(invalid_flag.ok)
        run.assert_not_called()


if __name__ == "__main__":
    unittest.main()
