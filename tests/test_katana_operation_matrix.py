"""Parser and argv regression coverage for supported Katana crawl profiles."""

import unittest
from types import SimpleNamespace
from unittest.mock import patch

from parser.dictionary import parse
from engine.adapters import katana_adapter


class KatanaOperationMatrixTests(unittest.TestCase):
    def test_all_16_depth_javascript_and_known_file_profiles(self):
        seen = set()
        for depth in range(1, 5):
            for javascript in (False, True):
                for known_files in (False, True):
                    extras = []
                    expected = {"depth": depth}
                    if javascript:
                        extras.append("and include javascript endpoints")
                        expected["javascript"] = True
                    if known_files:
                        extras.append("and include robots.txt and sitemap.xml")
                        expected["known_files"] = True
                    command = ("crawl example.com to depth " + str(depth) + " " + " ".join(extras)).strip()
                    with self.subTest(command=command):
                        intent = parse(command)
                        self.assertIsNotNone(intent, command)
                        self.assertEqual(intent.tool, "crawl_scan")
                        self.assertEqual(intent.extra, expected)

                        fake_process = SimpleNamespace(returncode=0, stdout="", stderr="")
                        with patch.object(katana_adapter, "check_binary", return_value=True), patch.object(
                            katana_adapter, "run", return_value=fake_process
                        ) as run_tool:
                            result = katana_adapter.scan("example.com", options=intent.extra)

                        self.assertTrue(result.ok, command)
                        argv = run_tool.call_args.args[0]
                        self.assertEqual(argv[argv.index("-d") + 1], str(depth))
                        self.assertEqual("-jc" in argv, javascript)
                        self.assertEqual("-kf" in argv, known_files)
                        seen.add((depth, javascript, known_files))

        self.assertEqual(len(seen), 16)


if __name__ == "__main__":
    unittest.main()
