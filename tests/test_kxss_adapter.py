"""Regression tests for the kxss adapter's shared execution path."""

import unittest
from types import SimpleNamespace
from unittest.mock import patch

from engine.adapters import kxss_adapter


class KxssAdapterTests(unittest.TestCase):
    def test_kxss_uses_shared_runner_with_stdin_and_timeout(self):
        process = SimpleNamespace(returncode=0, stdout="https://example.org/?q=reflected", stderr="")
        with patch.object(kxss_adapter, "check_binary", return_value=True), patch.object(
            kxss_adapter, "run", return_value=process
        ) as runner:
            result = kxss_adapter.scan("example.org/?q=test")

        self.assertTrue(result.ok)
        runner.assert_called_once_with(
            ["kxss"], timeout=45, input_text="https://example.org/?q=test\n"
        )

    def test_kxss_returns_controlled_error_when_execution_fails(self):
        with patch.object(kxss_adapter, "check_binary", return_value=True), patch.object(
            kxss_adapter, "run", side_effect=RuntimeError("internal detail")
        ):
            result = kxss_adapter.scan("example.org")

        self.assertFalse(result.ok)
        self.assertEqual(
            result.error,
            "The reflected-parameter check could not be completed.",
        )
        self.assertNotIn("internal detail", result.error)


if __name__ == "__main__":
    unittest.main()
