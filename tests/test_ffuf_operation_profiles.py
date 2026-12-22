"""Regression tests for FFUF's bounded wordlist, extension and rate profiles."""

import json
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from parser.dictionary import parse
from engine.adapters import ffuf_adapter


class FfufOperationParserTests(unittest.TestCase):
    def test_wordlist_profiles(self):
        cases = (
            ("scan example.com for hidden files using the api wordlist", "api"),
            ("scan example.com for hidden files using the admin wordlist", "admin"),
            ("scan example.com for hidden files using the backup wordlist", "backup"),
        )
        for phrase, expected in cases:
            with self.subTest(phrase=phrase):
                intent = parse(phrase)
                self.assertEqual(intent.tool, "directory_scan")
                self.assertEqual(intent.extra, {"wordlist_profile": expected})

    def test_extension_profiles(self):
        cases = (
            ("scan example.com for hidden files with the web extension profile", "web"),
            ("scan example.com for hidden files with the scripts extension profile", "scripts"),
            ("scan example.com for hidden files with the backup extension profile", "backup"),
        )
        for phrase, expected in cases:
            with self.subTest(phrase=phrase):
                intent = parse(phrase)
                self.assertEqual(intent.tool, "directory_scan")
                self.assertEqual(intent.extra, {"extension_profile": expected})

    def test_request_rate_profile(self):
        intent = parse("scan example.com for hidden files at 5 requests per second")
        self.assertEqual(intent.tool, "directory_scan")
        self.assertEqual(intent.extra, {"rate_per_second": 5})
        self.assertIsNone(parse("scan example.com for hidden files at 50 requests per second"))


class FfufAdapterTests(unittest.TestCase):
    @staticmethod
    def fake_run(captured):
        def run(command, timeout):
            wordlist_path = command[command.index("-w") + 1]
            with open(wordlist_path, encoding="utf-8") as wordlist:
                captured["wordlist"] = wordlist.read().splitlines()
            output_path = command[command.index("-o") + 1]
            with open(output_path, "w", encoding="utf-8") as output:
                json.dump({"results": []}, output)
            captured["command"] = command
            captured["timeout"] = timeout
            return SimpleNamespace(returncode=0, stdout="", stderr="")
        return run

    def test_default_command_remains_the_existing_quick_profile(self):
        captured = {}
        with patch.object(ffuf_adapter, "check_binary", return_value=True), patch.object(
            ffuf_adapter, "run", side_effect=self.fake_run(captured)
        ) as run:
            result = ffuf_adapter.scan("example.com")
        self.assertTrue(result.ok)
        command = captured["command"]
        self.assertEqual(command[0:4], ["ffuf", "-u", "https://example.com/FUZZ", "-w"])
        self.assertEqual(command[5:7], ["-mc", "200,301,302,403"])
        self.assertEqual(captured["wordlist"], ffuf_adapter._DEFAULT_WORDLIST)
        self.assertIn("-of", command)
        self.assertIn("json", command)
        self.assertNotIn("-rate", command)
        self.assertNotIn("-e", command)

    def test_profiles_translate_to_only_allowlisted_flags(self):
        captured = {}
        with patch.object(ffuf_adapter, "check_binary", return_value=True), patch.object(
            ffuf_adapter, "run", side_effect=self.fake_run(captured)
        ) as run:
            result = ffuf_adapter.scan(
                "example.com",
                options={
                    "wordlist_profile": "api",
                    "extension_profile": "scripts",
                    "rate_per_second": 5,
                },
            )
        self.assertTrue(result.ok)
        command = captured["command"]
        self.assertIn("-e", command)
        self.assertEqual(command[command.index("-e") + 1], ".js,.json,.xml")
        self.assertIn("-rate", command)
        self.assertEqual(command[command.index("-rate") + 1], "5")
        self.assertIn("-t", command)
        self.assertEqual(command[command.index("-t") + 1], "10")
        self.assertIn("graphql", captured["wordlist"])
        self.assertFalse(__import__("os").path.exists(command[command.index("-w") + 1]))

    def test_invalid_profile_and_untrusted_extensions_are_rejected(self):
        with patch.object(ffuf_adapter, "check_binary", return_value=True), patch.object(
            ffuf_adapter, "run"
        ) as run:
            invalid_profile = ffuf_adapter.scan("example.com", options={"wordlist_profile": "--help"})
            invalid_extensions = ffuf_adapter.scan("example.com", options={"extension_profile": "../../etc"})
            invalid_rate = ffuf_adapter.scan("example.com", options={"rate_per_second": 100})
        self.assertFalse(invalid_profile.ok)
        self.assertFalse(invalid_extensions.ok)
        self.assertFalse(invalid_rate.ok)
        run.assert_not_called()


if __name__ == "__main__":
    unittest.main()
