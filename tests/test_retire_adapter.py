"""Regression tests for the Retire.js website scanner executable."""
import unittest
from types import SimpleNamespace
from unittest.mock import patch
from engine.adapters import retire_adapter

class RetireAdapterTests(unittest.TestCase):
    def test_uses_supported_site_scanner_cli(self):
        process = SimpleNamespace(returncode=0, stdout="Found jQuery 1.8.0", stderr="")
        with patch.object(retire_adapter, "check_binary", return_value=True), patch.object(retire_adapter, "run", return_value=process) as run:
            result = retire_adapter.scan("https://example.com")
        self.assertTrue(result.ok)
        self.assertEqual(run.call_args.args[0], ["retire-site-scanner", "https://example.com"])

    def test_adds_https_for_bare_domains(self):
        process = SimpleNamespace(returncode=0, stdout="", stderr="")
        with patch.object(retire_adapter, "check_binary", return_value=True), patch.object(retire_adapter, "run", return_value=process) as run:
            retire_adapter.scan("example.com")
        self.assertEqual(run.call_args.args[0], ["retire-site-scanner", "https://example.com"])

    def test_reports_missing_site_scanner_binary(self):
        with patch.object(retire_adapter, "check_binary", return_value=False):
            result = retire_adapter.scan("example.com")
        self.assertFalse(result.ok)
        self.assertIn("retire-site-scanner", result.error)

if __name__ == "__main__":
    unittest.main()
