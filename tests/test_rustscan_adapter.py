"""Regression tests for safe RustScan defaults."""

import unittest
from types import SimpleNamespace
from unittest.mock import patch

from engine.adapters import rustscan_adapter


class RustScanAdapterTests(unittest.TestCase):
    @patch("engine.adapters.rustscan_adapter.run")
    @patch("engine.adapters.rustscan_adapter.check_binary", return_value=True)
    def test_uses_bounded_batch_size_and_nmap_no_ping(self, _check, run):
        run.return_value = SimpleNamespace(
            returncode=0,
            stdout="80/tcp open http\n",
            stderr="",
        )

        result = rustscan_adapter.scan("example.com")

        self.assertTrue(result.ok)
        self.assertIn("80/tcp open http", result.findings)
        run.assert_called_once_with(
            ["rustscan", "-a", "example.com", "-b", "500", "--", "-Pn", "-sV"],
            timeout=120,
        )

    @patch("engine.adapters.rustscan_adapter.run")
    @patch("engine.adapters.rustscan_adapter.check_binary", return_value=False)
    def test_reports_missing_binary_without_running(self, _check, run):
        result = rustscan_adapter.scan("example.com")

        self.assertFalse(result.ok)
        self.assertIn("RustScan is not installed", result.error)
        run.assert_not_called()


if __name__ == "__main__":
    unittest.main()
