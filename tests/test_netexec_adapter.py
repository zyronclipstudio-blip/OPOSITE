"""Regression tests for the maintained NetExec-backed SMB adapter."""

import unittest
from types import SimpleNamespace
from unittest.mock import patch

from engine.adapters import crackmapexec_adapter


class NetExecAdapterTests(unittest.TestCase):
    @patch("engine.adapters.crackmapexec_adapter.run")
    @patch("engine.adapters.crackmapexec_adapter.check_binary")
    def test_uses_nxc_when_legacy_cme_names_are_unavailable(self, check, run):
        check.side_effect = [False, False, False, True]
        run.return_value = SimpleNamespace(
            returncode=0,
            stdout="SMB  example.com 445  SERVER  [*] Windows Server",
            stderr="",
        )

        result = crackmapexec_adapter.scan("example.com")

        self.assertTrue(result.ok)
        self.assertIn("SMB", result.findings[0])
        run.assert_called_once_with(["nxc", "smb", "example.com"], timeout=60)

    @patch("engine.adapters.crackmapexec_adapter.check_binary", return_value=False)
    def test_missing_tool_message_points_to_maintained_successor(self, _check):
        result = crackmapexec_adapter.scan("example.com")

        self.assertFalse(result.ok)
        self.assertIn("NetExec", result.error)
        self.assertIn("Pennyw0rth/NetExec", result.error)


if __name__ == "__main__":
    unittest.main()
