"""Regression tests for DNSSEC adapter process-failure handling."""

import subprocess
import unittest
from unittest.mock import patch

from engine.adapters import dnssec_adapter


class DNSSECAdapterTests(unittest.TestCase):
    @patch("engine.adapters.dnssec_adapter.check_binary", return_value=True)
    @patch("engine.adapters.dnssec_adapter.run")
    def test_remote_worker_failure_is_not_reported_as_missing_dnssec(
        self, run_tool, _check_binary
    ):
        run_tool.return_value = subprocess.CompletedProcess(
            ["dig"], -1, "", "Tools-service connection failed."
        )

        result = dnssec_adapter.scan("example.org")

        self.assertFalse(result.ok)
        self.assertIn("Tools-service connection failed", result.error)
        self.assertEqual(result.findings, [])

    @patch("engine.adapters.dnssec_adapter.check_binary", return_value=True)
    @patch("engine.adapters.dnssec_adapter.run")
    def test_nonzero_dig_exit_is_reported_as_failure(self, run_tool, _check_binary):
        run_tool.return_value = subprocess.CompletedProcess(
            ["dig"], 9, "", "network unreachable"
        )

        result = dnssec_adapter.scan("example.org")

        self.assertFalse(result.ok)
        self.assertIn("network unreachable", result.error)
        self.assertEqual(result.findings, [])

    @patch("engine.adapters.dnssec_adapter.check_binary", return_value=True)
    @patch("engine.adapters.dnssec_adapter.run")
    def test_successful_empty_dnskey_response_is_a_valid_negative_finding(
        self, run_tool, _check_binary
    ):
        run_tool.return_value = subprocess.CompletedProcess(["dig"], 0, "", "")

        result = dnssec_adapter.scan("example.org")

        self.assertTrue(result.ok)
        self.assertIn("no DNSSEC records", result.findings[0])


if __name__ == "__main__":
    unittest.main()
