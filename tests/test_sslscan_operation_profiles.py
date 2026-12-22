"""Regression tests for SSLScan's certificate, cipher and protocol-display profiles."""

import unittest
from types import SimpleNamespace
from unittest.mock import patch

from parser.dictionary import parse
from engine.adapters import sslscan_adapter


class SslscanParserTests(unittest.TestCase):
    def test_certificate_and_cipher_profiles(self):
        cases = (
            ("check example.com and show the full certificate chain", {"full_certificate_chain": True}),
            ("check example.com and include rejected ciphers", {"show_rejected_ciphers": True}),
            ("check example.com and show iana cipher names", {"iana_cipher_names": True}),
            ("check example.com using ipv6", {"force_ipv6": True}),
            ("check example.com and show accepted client certificate authorities", {"show_client_cas": True}),
            ("check example.com and show key exchange details", {"cipher_details": True}),
            ("check example.com:3389 as an rdp service", {"rdp": True}),
        )
        for phrase, expected in cases:
            with self.subTest(phrase=phrase):
                intent = parse(phrase)
                self.assertEqual(intent.tool, "quick_tls_scan")
                self.assertEqual(intent.extra, expected)
                self.assertEqual(intent.risk, "passive")


class SslscanAdapterTests(unittest.TestCase):
    @staticmethod
    def process():
        return SimpleNamespace(
            returncode=0,
            stdout="Accepted TLSv1.3 cipher\nSubject: CN=example.com\n",
            stderr="",
        )

    def test_default_quick_scan_is_unchanged(self):
        with patch.object(sslscan_adapter, "check_binary", return_value=True), patch.object(
            sslscan_adapter, "run", return_value=self.process()
        ) as run:
            result = sslscan_adapter.scan("example.com")
        self.assertTrue(result.ok)
        self.assertEqual(run.call_args.args[0], ["sslscan", "--no-colour", "example.com"])
        self.assertEqual(run.call_args.kwargs["timeout"], 60)

    def test_all_documented_display_and_connection_modes(self):
        options = {
            "full_certificate_chain": True,
            "show_rejected_ciphers": True,
            "iana_cipher_names": True,
            "force_ipv6": True,
            "show_client_cas": True,
            "cipher_details": True,
            "rdp": True,
        }
        with patch.object(sslscan_adapter, "check_binary", return_value=True), patch.object(
            sslscan_adapter, "run", return_value=self.process()
        ) as run:
            result = sslscan_adapter.scan("example.com:3389", options=options)
        self.assertTrue(result.ok)
        command = run.call_args.args[0]
        for flag in (
            "--show-certificates", "--failed", "--iana-names", "--ipv6",
            "--show-client-cas", "--cipher-details", "--rdp",
        ):
            self.assertIn(flag, command)
        self.assertEqual(command[-1], "example.com:3389")
        self.assertEqual(run.call_args.kwargs["timeout"], 90)

    def test_unknown_options_and_non_boolean_values_are_rejected(self):
        with patch.object(sslscan_adapter, "check_binary", return_value=True), patch.object(
            sslscan_adapter, "run"
        ) as run:
            unknown = sslscan_adapter.scan("example.com", options={"raw_args": ["--help"]})
            invalid = sslscan_adapter.scan("example.com", options={"rdp": "yes"})
        self.assertFalse(unknown.ok)
        self.assertFalse(invalid.ok)
        run.assert_not_called()


if __name__ == "__main__":
    unittest.main()
