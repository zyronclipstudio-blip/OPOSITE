"""Parser and argv regression coverage for Nuclei operation profiles."""

import unittest
from types import SimpleNamespace
from unittest.mock import patch

from parser.dictionary import parse
from engine.adapters import nuclei_adapter


class NucleiOperationMatrixTests(unittest.TestCase):
    def test_all_50_help_profiles_parse_and_build_safe_argv(self):
        severities = ["info", "low", "medium", "high", "critical"]
        tags = [
            ("cve", "cve"),
            ("misconfiguration", "misconfig"),
            ("exposure", "exposure"),
            ("technology templates", "tech"),
            ("ssl templates", "ssl"),
            ("dns templates", "dns"),
        ]
        cases = [
            (f"check example.com for {severity} severity vulnerabilities", {"severity": severity})
            for severity in severities
        ]
        for phrase, tag in tags:
            cases.append((
                f"check example.com for {phrase} vulnerabilities",
                {"tags": [tag]},
            ))
            for severity in severities:
                cases.append((
                    f"check example.com for {phrase} vulnerabilities at {severity} severity",
                    {"tags": [tag], "severity": severity},
                ))
        pairs = [(0, 1), (0, 2), (0, 3), (0, 4), (0, 5), (1, 2), (1, 3), (1, 4), (2, 3)]
        for left, right in pairs:
            a_phrase, a_tag = tags[left]
            b_phrase, b_tag = tags[right]
            cases.append((
                f"check example.com for {a_phrase} and {b_phrase} vulnerabilities at critical severity",
                {"tags": [a_tag, b_tag], "severity": "critical"},
            ))

        seen = set()
        for command, expected in cases:
            with self.subTest(command=command):
                intent = parse(command)
                self.assertIsNotNone(intent, command)
                self.assertEqual(intent.tool, "vuln_scan")
                self.assertEqual(intent.extra, expected)

                fake_process = SimpleNamespace(returncode=0, stdout="", stderr="")
                with patch.object(nuclei_adapter, "check_binary", return_value=True), patch.object(
                    nuclei_adapter, "run", return_value=fake_process
                ) as run_tool:
                    result = nuclei_adapter.scan("example.com", options=intent.extra)

                self.assertTrue(result.ok, command)
                argv = run_tool.call_args.args[0]
                self.assertEqual(argv[:4], ["nuclei", "-u", "https://example.com", "-silent"])
                if "tags" in expected:
                    self.assertIn("-tags", argv)
                    self.assertEqual(argv[argv.index("-tags") + 1], ",".join(expected["tags"]))
                if "severity" in expected:
                    self.assertIn("-severity", argv)
                    self.assertEqual(argv[argv.index("-severity") + 1], expected["severity"])
                self.assertNotIn(";", " ".join(argv))
                normalized = tuple(sorted(
                    (key, tuple(value) if isinstance(value, list) else value)
                    for key, value in intent.extra.items()
                ))
                seen.add(normalized)

        self.assertEqual(len(cases), 50)
        self.assertEqual(len(seen), 50)


if __name__ == "__main__":
    unittest.main()
