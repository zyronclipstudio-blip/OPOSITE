"""Regression tests for the current Mozilla Observatory CLI contract."""

import json
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from engine.adapters import observatory_adapter


class ObservatoryAdapterTests(unittest.TestCase):
    @patch("engine.adapters.observatory_adapter.check_binary", return_value=True)
    @patch("engine.adapters.observatory_adapter.run")
    def test_current_cli_and_nested_result(self, mock_run, _mock_check):
        mock_run.return_value = SimpleNamespace(
            returncode=0,
            stdout=json.dumps({
                "scan": {"grade": "A+", "score": 105},
                "tests": {
                    "strict-transport-security": {"pass": True},
                    "content-security-policy": {"pass": False},
                },
            }),
            stderr="",
        )

        result = observatory_adapter.scan("example.com")

        mock_run.assert_called_once_with(["observatory", "example.com"], timeout=60)
        self.assertTrue(result.ok)
        self.assertIn("Grade: A+ (score: 105)", result.findings)
        self.assertIn("Failed: content-security-policy", result.findings)

    @patch("engine.adapters.observatory_adapter.check_binary", return_value=True)
    @patch("engine.adapters.observatory_adapter.run")
    def test_legacy_flat_result_remains_supported(self, mock_run, _mock_check):
        mock_run.return_value = SimpleNamespace(
            returncode=0,
            stdout=json.dumps({"grade": "B", "score": 80, "tests": {}}),
            stderr="",
        )

        result = observatory_adapter.scan("example.com")

        self.assertTrue(result.ok)
        self.assertIn("Grade: B (score: 80)", result.findings)


if __name__ == "__main__":
    unittest.main()
