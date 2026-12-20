"""Regression tests for DNSSEC adapter error and response handling."""

import subprocess
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from engine.adapters import dnssec_adapter


class DNSSECAdapterTests(unittest.TestCase):
    @patch("engine.adapters.dnssec_adapter.check_binary", return_value=True)
    @patch("engine.adapters.dnssec_adapter.run")
    def test_nonzero_dig_exit_is_failure(self, mock_run, _check):
        mock_run.return_value = SimpleNamespace(returncode=1, stdout="", stderr="network error")
        result = dnssec_adapter.scan("example.com")
        self.assertFalse(result.ok)
        self.assertIn("network error", result.error)

    @patch("engine.adapters.dnssec_adapter.check_binary", return_value=True)
    @patch("engine.adapters.dnssec_adapter.run")
    def test_empty_output_is_inconclusive(self, mock_run, _check):
        mock_run.return_value = SimpleNamespace(returncode=0, stdout="", stderr="")
        result = dnssec_adapter.scan("example.com")
        self.assertFalse(result.ok)
        self.assertIn("no DNS response", result.error)

    @patch("engine.adapters.dnssec_adapter.check_binary", return_value=True)
    @patch("engine.adapters.dnssec_adapter.run")
    def test_nxdomain_is_failure(self, mock_run, _check):
        mock_run.return_value = SimpleNamespace(returncode=0, stdout=";; ->>HEADER<<- opcode: QUERY, status: NXDOMAIN, id: 1\n", stderr="")
        result = dnssec_adapter.scan("example.com")
        self.assertFalse(result.ok)
        self.assertIn("NXDOMAIN", result.error)

    @patch("engine.adapters.dnssec_adapter.check_binary", return_value=True)
    @patch("engine.adapters.dnssec_adapter.run")
    def test_servfail_is_inconclusive(self, mock_run, _check):
        mock_run.return_value = SimpleNamespace(returncode=0, stdout=";; ->>HEADER<<- opcode: QUERY, status: SERVFAIL, id: 1\n", stderr="")
        result = dnssec_adapter.scan("example.com")
        self.assertFalse(result.ok)
        self.assertIn("SERVFAIL", result.error)

    @patch("engine.adapters.dnssec_adapter.check_binary", return_value=True)
    @patch("engine.adapters.dnssec_adapter.run")
    def test_noerror_with_dnskey_is_success(self, mock_run, _check):
        output = ";; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 1\nexample.com. 3600 IN DNSKEY 257 3 8 AwEAAQ==\n"
        mock_run.return_value = SimpleNamespace(returncode=0, stdout=output, stderr="")
        result = dnssec_adapter.scan("example.com")
        self.assertTrue(result.ok)
        self.assertIn("1 DNSKEY record(s)", result.findings[0])

    @patch("engine.adapters.dnssec_adapter.check_binary", return_value=True)
    @patch("engine.adapters.dnssec_adapter.run")
    def test_noerror_without_dnskey_is_valid_negative_result(self, mock_run, _check):
        output = ";; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 1\n"
        mock_run.return_value = SimpleNamespace(returncode=0, stdout=output, stderr="")
        result = dnssec_adapter.scan("example.com")
        self.assertTrue(result.ok)
        self.assertIn("no DNSKEY records", result.findings[0])


if __name__ == "__main__":
    unittest.main()
