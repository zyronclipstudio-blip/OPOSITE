"""Parser and adapter regression coverage for FFUF operation combinations."""

import json
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from parser.dictionary import parse
from engine.adapters import ffuf_adapter


class FfufOperationMatrixTests(unittest.TestCase):
    def test_all_50_wordlist_extension_and_rate_profiles(self):
        wordlists = [
            ("", {}),
            ("using the api wordlist", {"wordlist_profile": "api"}),
            ("using the admin wordlist", {"wordlist_profile": "admin"}),
            ("using the backup wordlist", {"wordlist_profile": "backup"}),
        ]
        extensions = [
            ("", None),
            ("with the web extension profile", "web"),
            ("with the scripts extension profile", "scripts"),
            ("with the backup extension profile", "backup"),
        ]
        cases = []
        for wordlist_phrase, wordlist_options in wordlists:
            for extension_phrase, extension_value in extensions:
                for rate in (None, 5, 20):
                    parts = ["scan example.com for hidden files", wordlist_phrase, extension_phrase]
                    expected = dict(wordlist_options)
                    if extension_value:
                        expected["extension_profile"] = extension_value
                    if rate is not None:
                        parts.append(f"at {rate} requests per second")
                        expected["rate_per_second"] = rate
                    cases.append((" ".join(part for part in parts if part), expected))
        for rate in (1, 10):
            cases.append((
                f"scan example.com for hidden files at {rate} requests per second",
                {"rate_per_second": rate},
            ))

        seen = set()
        for command, expected in cases:
            with self.subTest(command=command):
                intent = parse(command)
                self.assertIsNotNone(intent, command)
                self.assertEqual(intent.tool, "directory_scan")
                self.assertEqual(intent.extra, expected)

                def fake_run(argv, timeout):
                    output_path = argv[argv.index("-o") + 1]
                    with open(output_path, "w", encoding="utf-8") as output:
                        json.dump({"results": []}, output)
                    return SimpleNamespace(returncode=0, stdout="", stderr="")

                with patch.object(ffuf_adapter, "check_binary", return_value=True), patch.object(
                    ffuf_adapter, "run", side_effect=fake_run
                ) as run_tool:
                    result = ffuf_adapter.scan("example.com", options=intent.extra)

                self.assertTrue(result.ok, command)
                argv = run_tool.call_args.args[0]
                self.assertEqual(argv[argv.index("-u") + 1], "https://example.com/FUZZ")
                if "extension_profile" in expected:
                    self.assertIn("-e", argv)
                if "rate_per_second" in expected:
                    self.assertEqual(argv[argv.index("-rate") + 1], str(expected["rate_per_second"]))
                seen.add(tuple(sorted(expected.items())))

        self.assertEqual(len(cases), 50)
        self.assertEqual(len(seen), 50)


if __name__ == "__main__":
    unittest.main()
