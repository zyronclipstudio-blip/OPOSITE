"""Parser and adapter coverage for combined testssl.sh checks."""

import unittest
from types import SimpleNamespace
from unittest.mock import patch

from parser.dictionary import parse
from engine.adapters import testssl_adapter


class TlsOperationMatrixTests(unittest.TestCase):
    def test_50_combined_check_profiles_build_expected_argv(self):
        checks = [
            ("protocols", "protocols", "--protocols"),
            ("cipher suites", "ciphers", "--each-cipher"),
            ("forward secrecy", "forward_secrecy", "--forward-secrecy"),
            ("server preference", "server_preference", "--server-preference"),
            ("server defaults", "server_defaults", "--server_defaults"),
            ("security headers", "headers", "--headers"),
        ]
        seen = set()
        for mask in range(1, 51):
            selected = [item for index, item in enumerate(checks) if mask & (1 << index)]
            phrases = [item[0] for item in selected]
            expected = [item[1] for item in selected]
            command = "check tls for example.com and " + " and ".join(phrases)
            with self.subTest(command=command):
                intent = parse(command)
                self.assertIsNotNone(intent, command)
                self.assertEqual(intent.tool, "tls_scan")
                self.assertEqual(intent.extra, {"checks": expected})

                fake_process = SimpleNamespace(returncode=0, stdout="", stderr="")
                with patch.object(testssl_adapter, "check_binary", return_value=True), patch.object(
                    testssl_adapter, "run", return_value=fake_process
                ) as run_tool:
                    result = testssl_adapter.scan("example.com", options=intent.extra)

                self.assertTrue(result.ok, command)
                argv = run_tool.call_args.args[0]
                for _, _, flag in selected:
                    self.assertIn(flag, argv)
                self.assertEqual(argv[-1], "https://example.com")
                seen.add(tuple(expected))

        self.assertEqual(len(seen), 50)


if __name__ == "__main__":
    unittest.main()
