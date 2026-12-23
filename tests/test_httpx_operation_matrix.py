"""Parser and argv regression coverage for every supported httpx probe set."""

import unittest
from types import SimpleNamespace
from unittest.mock import patch

from parser.dictionary import parse
from engine.adapters import httpx_adapter


class HttpxOperationMatrixTests(unittest.TestCase):
    def test_all_probe_combinations_parse_and_build_safe_argv(self):
        probes = [
            ("content length", "content_length", "-content-length"),
            ("content type", "content_type", "-content-type"),
            ("response time", "response_time", "-response-time"),
            ("redirect location", "redirect_location", "-location"),
        ]
        cases = [("check example.com alive", [])]
        for mask in range(1, 16):
            selected = [item for index, item in enumerate(probes) if mask & (1 << index)]
            phrases = [item[0] for item in selected]
            expected = [item[1] for item in selected]
            cases.append((
                "probe example.com and include " + " and ".join(phrases),
                expected,
            ))

        seen = set()
        for command, expected in cases:
            with self.subTest(command=command):
                intent = parse(command)
                self.assertIsNotNone(intent, command)
                self.assertEqual(intent.tool, "probe_scan")
                self.assertEqual(intent.extra.get("probes", []), expected)

                fake_process = SimpleNamespace(returncode=0, stdout="", stderr="")
                with patch.object(httpx_adapter, "check_binary", return_value=True), patch.object(
                    httpx_adapter, "run", return_value=fake_process
                ) as run_tool:
                    result = httpx_adapter.scan("example.com", options=intent.extra)

                self.assertTrue(result.ok, command)
                argv = run_tool.call_args.args[0]
                for _, key, flag in probes:
                    if key in expected:
                        self.assertIn(flag, argv)
                self.assertEqual(argv[argv.index("-u") + 1], "example.com")
                seen.add(tuple(expected))

        self.assertEqual(len(cases), 16)
        self.assertEqual(len(seen), 16)


if __name__ == "__main__":
    unittest.main()
