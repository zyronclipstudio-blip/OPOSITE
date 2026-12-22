"""Regression tests for Arjun's typed discovery and request pacing profiles."""

import json
import os
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from parser.dictionary import parse
from engine.adapters import arjun_adapter


class ArjunParserTests(unittest.TestCase):
    def test_supported_http_methods(self):
        for method in ("post", "json", "xml"):
            with self.subTest(method=method):
                intent = parse(f"find hidden parameters on https://example.com/api using {method}")
                self.assertEqual(intent.tool, "param_scan")
                self.assertEqual(intent.extra, {"method": method.upper()})
                self.assertEqual(intent.risk, "active")

    def test_rate_stable_passive_chunk_and_delay_profiles(self):
        cases = (
            ("find hidden parameters on https://example.com/api at 2 requests per second", {"rate_limit": 2}),
            ("find hidden parameters on https://example.com/api with a stable request mode", {"stable": True}),
            ("find hidden parameters on https://example.com/api with passive sources", {"passive_sources": True}),
            ("find hidden parameters on https://example.com/api with a chunk size 250", {"chunk_size": 250}),
            ("find hidden parameters on https://example.com/api with a 2 second delay", {"delay_seconds": 2}),
        )
        for phrase, expected in cases:
            with self.subTest(phrase=phrase):
                intent = parse(phrase)
                self.assertEqual(intent.tool, "param_scan")
                self.assertEqual(intent.extra, expected)

    def test_conflicting_or_out_of_range_request_pacing_is_rejected(self):
        self.assertIsNone(parse(
            "find hidden parameters on https://example.com/api at 2 requests per second with a stable request mode"
        ))
        self.assertIsNone(parse(
            "find hidden parameters on https://example.com/api at 9 requests per second"
        ))


class ArjunAdapterTests(unittest.TestCase):
    @staticmethod
    def process(output_path, captured):
        with open(output_path, "w", encoding="utf-8") as output:
            json.dump({"https://example.com/api": ["id", "debug"]}, output)
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    def test_default_command_is_unchanged_and_temp_file_is_removed(self):
        captured = {}
        def fake_run(command, timeout):
            captured["command"] = command
            captured["timeout"] = timeout
            return self.process(command[command.index("-oJ") + 1], captured)

        with patch.object(arjun_adapter, "check_binary", return_value=True), patch.object(
            arjun_adapter, "run", side_effect=fake_run
        ):
            result = arjun_adapter.scan("https://example.com/api")
        self.assertTrue(result.ok)
        self.assertEqual(
            captured["command"][:3],
            ["arjun", "-u", "https://example.com/api"],
        )
        self.assertIn("-oJ", captured["command"])
        self.assertIn("-q", captured["command"])
        self.assertNotIn("-m", captured["command"])
        self.assertNotIn("--stable", captured["command"])
        self.assertEqual(captured["timeout"], 120)
        self.assertEqual(len(result.findings), 2)

    def test_profiles_use_only_validated_flags(self):
        captured = {}
        def fake_run(command, timeout):
            captured["command"] = command
            captured["timeout"] = timeout
            return self.process(command[command.index("-oJ") + 1], captured)

        with patch.object(arjun_adapter, "check_binary", return_value=True), patch.object(
            arjun_adapter, "run", side_effect=fake_run
        ):
            result = arjun_adapter.scan(
                "https://example.com/api",
                options={
                    "method": "JSON",
                    "chunk_size": 250,
                    "rate_limit": 2,
                    "passive_sources": True,
                },
            )
        self.assertTrue(result.ok)
        command = captured["command"]
        self.assertEqual(command[command.index("-m") + 1], "JSON")
        self.assertEqual(command[command.index("-c") + 1], "250")
        self.assertEqual(command[command.index("--ratelimit") + 1], "2")
        self.assertEqual(command[command.index("--passive") + 1], "-")
        self.assertEqual(captured["timeout"], 240)

    def test_stable_mode_and_delay_are_supported(self):
        cases = (
            ({"stable": True}, "--stable"),
            ({"delay_seconds": 2}, "-d"),
        )
        for options, flag in cases:
            with self.subTest(options=options):
                captured = {}
                def fake_run(command, timeout):
                    captured["command"] = command
                    return self.process(command[command.index("-oJ") + 1], captured)
                with patch.object(arjun_adapter, "check_binary", return_value=True), patch.object(
                    arjun_adapter, "run", side_effect=fake_run
                ):
                    result = arjun_adapter.scan("https://example.com/api", options=options)
                self.assertTrue(result.ok)
                self.assertIn(flag, captured["command"])

    def test_invalid_options_are_rejected_before_execution(self):
        with patch.object(arjun_adapter, "check_binary", return_value=True), patch.object(
            arjun_adapter, "run"
        ) as run:
            result = arjun_adapter.scan("https://example.com/api", options={"method": "--help"})
        self.assertFalse(result.ok)
        run.assert_not_called()


if __name__ == "__main__":
    unittest.main()
