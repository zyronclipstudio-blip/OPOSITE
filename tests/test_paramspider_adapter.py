"""Tests for isolated ParamSpider result handling."""
import json
import unittest
from types import SimpleNamespace
from unittest.mock import patch
from engine.adapters import paramspider_adapter

class ParamSpiderAdapterTests(unittest.TestCase):
    @patch("engine.adapters.paramspider_adapter.check_binary", return_value=True)
    @patch("engine.adapters.paramspider_adapter.run")
    def test_uses_isolated_worker_and_returns_findings(self, mock_run, _check):
        report = {"returncode": 0, "stdout": "scan complete", "stderr": "", "findings": ["https://example.com/item?id=FUZZ"], "timed_out": False}
        mock_run.return_value = SimpleNamespace(returncode=0, stdout=json.dumps(report), stderr="")
        result = paramspider_adapter.scan("example.com")
        self.assertTrue(result.ok)
        self.assertEqual(result.findings, report["findings"])
        self.assertEqual(mock_run.call_args.args[0], ["paramspider-isolated", "-d", "example.com"])

    @patch("engine.adapters.paramspider_adapter.check_binary", return_value=True)
    @patch("engine.adapters.paramspider_adapter.run")
    def test_timeout_is_reported(self, mock_run, _check):
        report = {"returncode": 124, "stdout": "", "stderr": "", "findings": [], "timed_out": True}
        mock_run.return_value = SimpleNamespace(returncode=124, stdout=json.dumps(report), stderr="")
        result = paramspider_adapter.scan("example.com")
        self.assertFalse(result.ok)
        self.assertIn("50 seconds", result.error)

    @patch("engine.adapters.paramspider_adapter.check_binary", return_value=True)
    @patch("engine.adapters.paramspider_adapter.run")
    def test_invalid_worker_response_is_not_success(self, mock_run, _check):
        mock_run.return_value = SimpleNamespace(returncode=0, stdout="not json", stderr="")
        result = paramspider_adapter.scan("example.com")
        self.assertFalse(result.ok)
        self.assertIn("invalid isolated result", result.error)

    @patch("engine.adapters.paramspider_adapter.check_binary", return_value=False)
    def test_missing_isolated_wrapper_is_reported(self, _check):
        result = paramspider_adapter.scan("example.com")
        self.assertFalse(result.ok)
        self.assertIn("paramspider-isolated", result.error)

if __name__ == "__main__":
    unittest.main()
