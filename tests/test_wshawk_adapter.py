import unittest
from types import SimpleNamespace
from unittest.mock import patch

from engine.adapters import wshawk_adapter


class WSHawkAdapterTests(unittest.TestCase):
    def test_rejects_non_websocket_targets_before_binary_check(self):
        result = wshawk_adapter.scan("https://example.com")
        self.assertFalse(result.ok)
        self.assertIn("ws://", result.error)

    def test_rejects_embedded_credentials(self):
        result = wshawk_adapter.scan("wss://user:pass@example.com/ws")
        self.assertFalse(result.ok)
        self.assertIn("Credentials", result.error)

    @patch.object(wshawk_adapter, "run")
    @patch.object(wshawk_adapter, "check_binary", return_value=True)
    def test_runs_only_documented_endpoint_argument(self, _binary, run_tool):
        run_tool.return_value = SimpleNamespace(returncode=0, stdout="connected\nchecked\n", stderr="")
        result = wshawk_adapter.scan("wss://owned.example/ws")
        self.assertTrue(result.ok)
        run_tool.assert_called_once_with(["wshawk", "wss://owned.example/ws"], timeout=90)
        self.assertEqual(result.findings, ["connected", "checked"])


if __name__ == "__main__":
    unittest.main()
