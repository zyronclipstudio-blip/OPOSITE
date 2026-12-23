"""Parser and adapter regression coverage for Dirhunt operation profiles."""

import unittest
from types import SimpleNamespace
from unittest.mock import patch

from parser.dictionary import parse
from engine.adapters import dirhunt_adapter


class DirhuntOperationMatrixTests(unittest.TestCase):
    def test_50_depth_page_limit_delay_and_scope_profiles(self):
        cases = []
        for depth in (1, 2, 3, 4):
            for page_limit in (50, 100, 250, 500):
                for delay in (1, 2, 3):
                    cases.append((
                        f"do a smart directory search on example.com to depth {depth} "
                        f"with page limit {page_limit} and {delay} second delay",
                        {"max_depth": depth, "page_limit": page_limit, "delay_seconds": delay},
                    ))
        for delay in (1, 2):
            cases.append((
                f"do a smart directory search on example.com to depth 2 with page limit 100 "
                f"and {delay} second delay without following subdomains",
                {"max_depth": 2, "page_limit": 100, "delay_seconds": delay, "same_site_only": True},
            ))

        seen = set()
        for command, expected in cases:
            with self.subTest(command=command):
                intent = parse(command)
                self.assertIsNotNone(intent, command)
                self.assertEqual(intent.tool, "smart_directory_scan")
                self.assertEqual(intent.extra, expected)

                fake_process = SimpleNamespace(returncode=0, stdout="", stderr="")
                with patch.object(dirhunt_adapter, "check_binary", return_value=True), patch.object(
                    dirhunt_adapter, "run", return_value=fake_process
                ) as run_tool:
                    result = dirhunt_adapter.scan("example.com", options=intent.extra)

                self.assertTrue(result.ok, command)
                argv = run_tool.call_args.args[0]
                self.assertEqual(argv[argv.index("--max-depth") + 1], str(expected["max_depth"]))
                self.assertEqual(argv[argv.index("--limit") + 1], str(expected["page_limit"]))
                self.assertEqual(argv[argv.index("--delay") + 1], str(expected["delay_seconds"]))
                self.assertEqual("--not-follow-subdomains" in argv, expected.get("same_site_only", False))
                seen.add(tuple(sorted(expected.items())))

        self.assertEqual(len(cases), 50)
        self.assertEqual(len(seen), 50)


if __name__ == "__main__":
    unittest.main()
