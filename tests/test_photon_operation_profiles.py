"""Regression tests for Photon's bounded crawling and archive profiles."""

import os
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from parser.dictionary import parse
from engine.adapters import photon_adapter


class PhotonParserTests(unittest.TestCase):
    def test_depth_archive_and_url_only_options(self):
        depth = parse("do a deep crawl of example.com to depth 4")
        self.assertEqual(depth.tool, "deep_crawl_scan")
        self.assertEqual(depth.extra, {"depth": 4})

        archive = parse("do a deep crawl of example.com using archived urls")
        self.assertEqual(archive.extra, {"wayback": True})

        only_urls = parse("do a deep crawl of example.com and only extract urls")
        self.assertEqual(only_urls.extra, {"only_urls": True})

        threads = parse("do a deep crawl of example.com with 4 threads")
        self.assertEqual(threads.extra, {"threads": 4})

        self.assertIsNone(parse("do a deep crawl of example.com to depth 9"))
        self.assertIsNone(parse("do a deep crawl of example.com with 20 threads"))


class PhotonAdapterTests(unittest.TestCase):
    @staticmethod
    def process():
        return SimpleNamespace(returncode=0, stdout="crawl complete", stderr="")

    def test_default_profile_is_unchanged_and_temp_files_are_removed(self):
        captured = {}
        def fake_run(command, timeout):
            captured["command"] = command
            captured["timeout"] = timeout
            captured["out_dir"] = command[command.index("--output") + 1]
            return self.process()

        with patch.object(photon_adapter, "check_binary", return_value=True), patch.object(
            photon_adapter.tempfile, "mkdtemp", wraps=photon_adapter.tempfile.mkdtemp
        ), patch.object(photon_adapter, "run", side_effect=fake_run):
            result = photon_adapter.scan("example.com")
        self.assertTrue(result.ok)
        self.assertEqual(
            captured["command"][:5],
            ["photon", "-u", "https://example.com", "-l", "2"],
        )
        self.assertNotIn("--wayback", captured["command"])
        self.assertNotIn("--only-urls", captured["command"])
        self.assertNotIn("-t", captured["command"])
        self.assertEqual(captured["timeout"], 120)
        self.assertFalse(os.path.exists(captured["out_dir"]))

    def test_custom_profiles_are_allowlisted_and_temp_directory_is_removed(self):
        captured = {}
        def fake_run(command, timeout):
            captured["command"] = command
            captured["timeout"] = timeout
            captured["out_dir"] = command[command.index("--output") + 1]
            return self.process()

        with patch.object(photon_adapter, "check_binary", return_value=True), patch.object(
            photon_adapter, "run", side_effect=fake_run
        ):
            result = photon_adapter.scan(
                "example.com",
                options={"depth": 4, "threads": 4, "wayback": True, "only_urls": True},
            )
        self.assertTrue(result.ok)
        self.assertEqual(
            captured["command"][:7],
            ["photon", "-u", "https://example.com", "-l", "4", "--output", captured["out_dir"]],
        )
        self.assertIn("-t", captured["command"])
        self.assertEqual(captured["command"][captured["command"].index("-t") + 1], "4")
        self.assertIn("--wayback", captured["command"])
        self.assertIn("--only-urls", captured["command"])
        self.assertEqual(captured["timeout"], 210)
        self.assertFalse(os.path.exists(captured["out_dir"]))

    def test_invalid_profiles_do_not_start_photon(self):
        with patch.object(photon_adapter, "check_binary", return_value=True), patch.object(
            photon_adapter, "run"
        ) as run:
            result = photon_adapter.scan("example.com", options={"threads": 50})
        self.assertFalse(result.ok)
        run.assert_not_called()


if __name__ == "__main__":
    unittest.main()
