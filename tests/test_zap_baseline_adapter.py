"""Tests for OWASP ZAP Baseline adapter exit-code handling."""
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from engine.adapters import zap_adapter


class ZapBaselineAdapterTests(unittest.TestCase):
    @patch.object(zap_adapter, "check_binary", return_value=True)
    @patch.object(zap_adapter, "run")
    def test_alert_exit_codes_are_completed_scans(self, run, _check):
        for code in (0, 1, 2):
            run.return_value = SimpleNamespace(
                returncode=code,
                stdout="FAIL-NEW: High Risk Alert\nWARN-NEW: Medium Risk Alert\n",
                stderr="",
            )
            result = zap_adapter.scan("example.com")
            self.assertTrue(result.ok)
            self.assertEqual(result.error, "")
            self.assertIn("High Risk Alert", result.findings[0])

    @patch.object(zap_adapter, "check_binary", return_value=True)
    @patch.object(zap_adapter, "run")
    def test_runtime_error_exit_code_is_not_reported_as_success(self, run, _check):
        run.return_value = SimpleNamespace(
            returncode=3,
            stdout="",
            stderr="ZAP could not start",
        )
        result = zap_adapter.scan("example.com")
        self.assertFalse(result.ok)
        self.assertIn("could not start", result.error)

    @patch.object(zap_adapter, "check_binary", return_value=False)
    def test_missing_binary_is_reported(self, _check):
        result = zap_adapter.scan("example.com")
        self.assertFalse(result.ok)
        self.assertIn("OWASP ZAP is not installed", result.error)


if __name__ == "__main__":
    unittest.main()
