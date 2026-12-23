"""Parser and adapter regression coverage for Photon crawl profiles."""

import unittest
from types import SimpleNamespace
from unittest.mock import patch

from parser.dictionary import parse
from engine.adapters import photon_adapter


class PhotonOperationMatrixTests(unittest.TestCase):
    def test_all_64_depth_thread_archive_and_url_profiles(self):
        seen = set()
        for depth in range(1, 5):
            for threads in range(1, 5):
                for wayback in (False, True):
                    for only_urls in (False, True):
                        extras = []
                        expected = {"depth": depth, "threads": threads}
                        if wayback:
                            extras.append("using archived urls")
                            expected["wayback"] = True
                        if only_urls:
                            extras.append("and only extract urls")
                            expected["only_urls"] = True
                        thread_word = "thread" if threads == 1 else "threads"
                        command = (
                            f"do a deep crawl of example.com to depth {depth} "
                            f"with {threads} {thread_word} " + " ".join(extras)
                        ).strip()
                        with self.subTest(command=command):
                            intent = parse(command)
                            self.assertIsNotNone(intent, command)
                            self.assertEqual(intent.tool, "deep_crawl_scan")
                            self.assertEqual(intent.extra, expected)

                            fake_process = SimpleNamespace(returncode=0, stdout="", stderr="")
                            with patch.object(photon_adapter, "check_binary", return_value=True), patch.object(
                                photon_adapter, "run", return_value=fake_process
                            ) as run_tool:
                                result = photon_adapter.scan("example.com", options=intent.extra)

                            self.assertTrue(result.ok, command)
                            argv = run_tool.call_args.args[0]
                            self.assertEqual(argv[argv.index("-l") + 1], str(depth))
                            self.assertEqual(argv[argv.index("-t") + 1], str(threads))
                            self.assertEqual("--wayback" in argv, wayback)
                            self.assertEqual("--only-urls" in argv, only_urls)
                            seen.add((depth, threads, wayback, only_urls))

        self.assertEqual(len(seen), 64)


if __name__ == "__main__":
    unittest.main()
