"""Regression tests for focused testssl.sh operation profiles."""

import unittest
from types import SimpleNamespace
from unittest.mock import patch

from parser.dictionary import parse
from engine.adapters import testssl_adapter


class TestSslOperationParserTests(unittest.TestCase):
    def test_supported_tls_check_profiles(self):
        cases = (
            ("check tls for example.com and protocols", "protocols"),
            ("check tls for example.com and cipher suites", "ciphers"),
            ("check tls for example.com and forward secrecy", "forward_secrecy"),
            ("check tls for example.com and server preference", "server_preference"),
            ("check tls for example.com and server defaults", "server_defaults"),
            ("check tls for example.com and security headers", "headers"),
        )
        for phrase, expected in cases:
            with self.subTest(phrase=phrase):
                intent = parse(phrase)
                self.assertEqual(intent.tool, "tls_scan")
                self.assertEqual(intent.extra, {"checks": [expected]})
                self.assertEqual(intent.risk, "active")


class TestSslOperationAdapterTests(unittest.TestCase):
    @staticmethod
    def process():
        return SimpleNamespace(returncode=0, stdout="TLS 1.3 offered", stderr="")

    def test_default_fast_profile_is_unchanged(self):
        with patch.object(testssl_adapter, "check_binary", return_value=True), patch.object(
            testssl_adapter, "run", return_value=self.process()
        ) as run:
            result = testssl_adapter.scan("example.com")
        self.assertTrue(result.ok)
        self.assertEqual(
            run.call_args.args[0],
            ["testssl.sh", "--quiet", "--color", "0", "--fast", "https://example.com"],
        )

    def test_each_explicit_check_uses_only_the_selected_single_check_flag(self):
        cases = (
            ("protocols", "--protocols"),
            ("ciphers", "--each-cipher"),
            ("forward_secrecy", "--forward-secrecy"),
            ("server_preference", "--server-preference"),
            ("server_defaults", "--server_defaults"),
            ("headers", "--headers"),
        )
        for check, flag in cases:
            with self.subTest(check=check), patch.object(
                testssl_adapter, "check_binary", return_value=True
            ), patch.object(testssl_adapter, "run", return_value=self.process()) as run:
                result = testssl_adapter.scan("example.com", options={"checks": [check]})
                self.assertTrue(result.ok)
                command = run.call_args.args[0]
                self.assertIn(flag, command)
                self.assertNotIn("--fast", command)
                self.assertEqual(command[-1], "https://example.com")

    def test_testssl_rejects_unrecognized_checks(self):
        with patch.object(testssl_adapter, "check_binary", return_value=True), patch.object(
            testssl_adapter, "run"
        ) as run:
            result = testssl_adapter.scan("example.com", options={"checks": ["--help"]})
        self.assertFalse(result.ok)
        run.assert_not_called()


if __name__ == "__main__":
    unittest.main()
