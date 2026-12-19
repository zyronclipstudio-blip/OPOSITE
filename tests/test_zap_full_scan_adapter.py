"""Tests for the dedicated ZAP Full Scan adapter."""
import subprocess
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from engine.adapters import zap_full_scan_adapter


class ZapFullScanAdapterTests(unittest.TestCase):
    @patch.object(zap_full_scan_adapter, "check_binary", return_value=True)
    @patch.object(zap_full_scan_adapter, "run")
    def test_uses_full_scan_and_treats_alert_exit_codes_as_completed(self, run, _check):
        run.return_value = SimpleNamespace(
            returncode=1,
            stdout="FAIL-NEW: High Risk Alert\nWARN-NEW: Medium Risk Alert\n",
            stderr="",
        )
        result = zap_full_scan_adapter.scan("example.com")
        self.assertTrue(result.ok)
        self.assertEqual(result.tool, "zap-full-scan")
        self.assertIn("High Risk Alert", result.findings[0])
        command = run.call_args.args[0]
        self.assertEqual(command[0], "zap-full-scan.py")
        self.assertEqual(command[2], "https://example.com")
        self.assertIn("-m", command)
        self.assertIn("-T", command)

    @patch.object(zap_full_scan_adapter, "check_binary", return_value=True)
    @patch.object(zap_full_scan_adapter, "run")
    def test_exit_code_three_is_a_scan_failure(self, run, _check):
        run.return_value = SimpleNamespace(returncode=3, stdout="", stderr="startup failed")
        result = zap_full_scan_adapter.scan("https://example.com")
        self.assertFalse(result.ok)
        self.assertIn("startup failed", result.error)

    @patch.object(zap_full_scan_adapter, "check_binary", return_value=True)
    @patch.object(zap_full_scan_adapter, "run", side_effect=subprocess.TimeoutExpired("zap-full-scan.py", 360))
    def test_timeout_is_reported_cleanly(self, _run, _check):
        result = zap_full_scan_adapter.scan("example.com")
        self.assertFalse(result.ok)
        self.assertIn("six-minute", result.error)

    @patch.object(zap_full_scan_adapter, "check_binary", return_value=False)
    def test_missing_worker_binary_is_reported(self, _check):
        result = zap_full_scan_adapter.scan("example.com")
        self.assertFalse(result.ok)
        self.assertIn("dedicated ZAP worker", result.error)


if __name__ == "__main__":
    unittest.main()
