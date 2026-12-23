"""Parser and adapter coverage for 50 safe Arjun operation profiles."""

import json
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from parser.dictionary import parse
from engine.adapters import arjun_adapter


class ArjunOperationMatrixTests(unittest.TestCase):
    def test_50_method_chunk_rate_delay_and_stable_profiles(self):
        cases = []
        methods = ["get", "post", "json", "xml"]
        for method in methods:
            for chunk in (25, 50, 100, 250, 500):
                cases.append((
                    f"find hidden parameters on https://example.com/api using {method} with a chunk size {chunk}",
                    {"method": method.upper(), "chunk_size": chunk},
                ))
        for method in methods:
            for rate in (1, 2, 3, 4, 5):
                cases.append((
                    f"find hidden parameters on https://example.com/api using {method} at {rate} requests per second",
                    {"method": method.upper(), "rate_limit": rate},
                ))
        for method in methods:
            for delay in (1, 2):
                cases.append((
                    f"find hidden parameters on https://example.com/api using {method} with {delay} second delay",
                    {"method": method.upper(), "delay_seconds": delay},
                ))
        for method in ("get", "post"):
            cases.append((
                f"find hidden parameters on https://example.com/api using {method} with a stable request mode",
                {"method": method.upper(), "stable": True},
            ))

        seen = set()
        for command, expected in cases:
            with self.subTest(command=command):
                intent = parse(command)
                self.assertIsNotNone(intent, command)
                self.assertEqual(intent.tool, "param_scan")
                self.assertEqual(intent.extra, expected)

                def fake_run(argv, timeout):
                    output_path = argv[argv.index("-oJ") + 1]
                    with open(output_path, "w", encoding="utf-8") as output:
                        json.dump({}, output)
                    return SimpleNamespace(returncode=0, stdout="", stderr="")

                with patch.object(arjun_adapter, "check_binary", return_value=True), patch.object(
                    arjun_adapter, "run", side_effect=fake_run
                ) as run_tool:
                    result = arjun_adapter.scan("https://example.com/api", options=intent.extra)

                self.assertTrue(result.ok, command)
                argv = run_tool.call_args.args[0]
                if expected["method"] != "GET":
                    self.assertEqual(argv[argv.index("-m") + 1], expected["method"])
                if "chunk_size" in expected:
                    self.assertEqual(argv[argv.index("-c") + 1], str(expected["chunk_size"]))
                if "rate_limit" in expected:
                    self.assertEqual(argv[argv.index("--ratelimit") + 1], str(expected["rate_limit"]))
                if "delay_seconds" in expected:
                    self.assertEqual(argv[argv.index("-d") + 1], str(expected["delay_seconds"]))
                self.assertEqual("--stable" in argv, expected.get("stable", False))
                normalized = tuple(sorted(expected.items()))
                seen.add(normalized)

        self.assertEqual(len(cases), 50)
        self.assertEqual(len(seen), 50)


if __name__ == "__main__":
    unittest.main()
