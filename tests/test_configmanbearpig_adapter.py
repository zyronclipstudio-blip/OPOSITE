"""Safety and failure-path tests for the local ConfigManBearPig adapter."""

import subprocess
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from engine.adapters import configmanbearpig_adapter as adapter
from engine.adapters.base import LOCAL_ONLY_BINARIES
from engine import installer


class ConfigManBearPigAdapterTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.home = Path(self.temp.name) / "home"
        self.home.mkdir()

    @patch.object(adapter, "check_binary", return_value=True)
    @patch.object(adapter, "run")
    def test_forces_dc_only_local_collection_and_never_passes_credentials(self, run_tool, _binary):
        def complete(command, timeout):
            output = Path(command[3])
            (output / "graph").mkdir(parents=True)
            (output / "graph" / "sccm_graph.json").write_text("{}", encoding="utf-8")
            return SimpleNamespace(returncode=0, stdout="Collected SCCM discovery metadata", stderr="")

        run_tool.side_effect = complete
        with patch.object(adapter.Path, "home", return_value=self.home):
            result = adapter.scan("example.internal")

        self.assertTrue(result.ok)
        command = run_tool.call_args.args[0]
        self.assertEqual(command[:3], ["openhound", "collect", "sccm"])
        self.assertEqual(command[4:], ["--run-all", "--dc-only", "--domain", "example.internal"])
        self.assertEqual(run_tool.call_args.kwargs, {"timeout": 1800})
        self.assertFalse(any(flag in command for flag in ("-p", "--password", "--nt-hash", "--ticket", "--proxy")))
        self.assertTrue(any("saved locally" in item for item in result.findings))
        self.assertTrue(any("per-host probing was disabled" in item for item in result.findings))

    def test_rejects_invalid_domain_before_binary_check(self):
        with patch.object(adapter, "check_binary") as binary:
            result = adapter.scan("example.internal; --proxy attacker")
        self.assertFalse(result.ok)
        self.assertIn("one authorized", result.error)
        binary.assert_not_called()

    @patch.object(adapter, "check_binary", return_value=False)
    def test_missing_installation_returns_official_install_instructions(self, _binary):
        result = adapter.scan("example.internal")
        self.assertFalse(result.ok)
        self.assertIn("Python 3.13 or 3.14", result.error)
        self.assertIn("SpecterOps/ConfigManBearPig", result.error)

    @patch.object(adapter, "check_binary", return_value=True)
    @patch.object(adapter, "run", return_value=SimpleNamespace(returncode=2, stdout="", stderr="collection failed"))
    def test_reports_nonzero_exit(self, _run, _binary):
        with patch.object(adapter.Path, "home", return_value=self.home):
            result = adapter.scan("example.internal")
        self.assertFalse(result.ok)
        self.assertEqual(result.error, "collection failed")

    @patch.object(adapter, "check_binary", return_value=True)
    @patch.object(adapter, "run", return_value=SimpleNamespace(returncode=0, stdout="done", stderr=""))
    def test_requires_expected_graph_output(self, _run, _binary):
        with patch.object(adapter.Path, "home", return_value=self.home):
            result = adapter.scan("example.internal")
        self.assertFalse(result.ok)
        self.assertIn("without producing", result.error)

    @patch.object(adapter, "check_binary", return_value=True)
    @patch.object(adapter, "run", side_effect=subprocess.TimeoutExpired("openhound", 1800))
    def test_stops_on_timeout(self, _run, _binary):
        with patch.object(adapter.Path, "home", return_value=self.home):
            result = adapter.scan("example.internal")
        self.assertFalse(result.ok)
        self.assertIn("1,800-second", result.error)

    def test_binary_is_local_only_and_installer_points_to_official_upstream(self):
        self.assertIn("openhound", LOCAL_ONLY_BINARIES)
        self.assertIn("https://github.com/SpecterOps/ConfigManBearPig", installer._MANUAL_DOWNLOAD_URLS["openhound"])


if __name__ == "__main__":
    unittest.main()
