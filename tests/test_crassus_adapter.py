"""Local-only argument-safety and failure-path tests for the Crassus adapter."""

import subprocess
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from engine.adapters import crassus_adapter
from engine.adapters.base import LOCAL_ONLY_BINARIES
from engine import installer


class CrassusAdapterTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.home = Path(self.temp.name) / "home"
        self.home.mkdir()
        self.trace = Path(self.temp.name) / "ProcMon Boot Log.PML"
        self.trace.write_bytes(b"synthetic PML test fixture")

    @patch("engine.adapters.crassus_adapter.platform.system", return_value="Windows")
    @patch("engine.adapters.crassus_adapter.check_binary", return_value=True)
    @patch("engine.adapters.crassus_adapter.subprocess.run")
    def test_runs_the_trace_as_one_argument_and_keeps_outputs_local(self, run_tool, _binary, _windows):
        def complete(_args, **kwargs):
            Path(kwargs["cwd"], "results.csv").write_text("finding", encoding="utf-8")
            Path(kwargs["cwd"], "stubs").mkdir()
            return SimpleNamespace(returncode=0, stdout="Found a writable DLL path", stderr="")

        run_tool.side_effect = complete
        with patch.object(crassus_adapter.Path, "home", return_value=self.home):
            result = crassus_adapter.scan(str(self.trace))

        self.assertTrue(result.ok)
        args = run_tool.call_args.args[0]
        self.assertEqual(args, ["Crassus.exe", str(self.trace.resolve())])
        self.assertEqual(run_tool.call_args.kwargs["shell"], False)
        self.assertEqual(run_tool.call_args.kwargs["timeout"], 600)
        output_dir = Path(run_tool.call_args.kwargs["cwd"])
        self.assertTrue(output_dir.is_relative_to(self.home / ".oposite" / "reports" / "crassus"))
        self.assertTrue((output_dir / "results.csv").is_file())
        self.assertTrue(any("No generated source was compiled or executed" in item for item in result.findings))

    def test_rejects_non_pml_input_before_launch(self):
        with patch.object(crassus_adapter, "check_binary") as binary:
            result = crassus_adapter.scan("C:/temp/trace.txt")
        self.assertFalse(result.ok)
        self.assertIn(".PML", result.error)
        binary.assert_not_called()

    @patch("engine.adapters.crassus_adapter.platform.system", return_value="Windows")
    def test_rejects_missing_trace_before_launch(self, _platform):
        with patch.object(crassus_adapter, "check_binary") as binary:
            result = crassus_adapter.scan(str(Path(self.temp.name) / "missing.PML"))
        self.assertFalse(result.ok)
        self.assertIn("could not be found", result.error)
        binary.assert_not_called()

    @patch("engine.adapters.crassus_adapter.platform.system", return_value="Linux")
    def test_rejects_non_windows_execution(self, _platform):
        result = crassus_adapter.scan(str(self.trace))
        self.assertFalse(result.ok)
        self.assertIn("Windows-only", result.error)

    @patch("engine.adapters.crassus_adapter.platform.system", return_value="Windows")
    @patch("engine.adapters.crassus_adapter.check_binary", return_value=False)
    def test_reports_missing_local_binary(self, _binary, _platform):
        result = crassus_adapter.scan(str(self.trace))
        self.assertFalse(result.ok)
        self.assertIn("Crassus is not installed", result.error)

    @patch("engine.adapters.crassus_adapter.platform.system", return_value="Windows")
    @patch("engine.adapters.crassus_adapter.check_binary", return_value=True)
    @patch("engine.adapters.crassus_adapter.subprocess.run", side_effect=subprocess.TimeoutExpired("Crassus.exe", 600))
    def test_stops_on_timeout(self, _run, _binary, _platform):
        with patch.object(crassus_adapter.Path, "home", return_value=self.home):
            result = crassus_adapter.scan(str(self.trace))
        self.assertFalse(result.ok)
        self.assertIn("600-second", result.error)

    @patch("engine.adapters.crassus_adapter.platform.system", return_value="Windows")
    @patch("engine.adapters.crassus_adapter.check_binary", return_value=True)
    @patch("engine.adapters.crassus_adapter.subprocess.run", return_value=SimpleNamespace(returncode=3, stdout="", stderr="failed"))
    def test_reports_nonzero_exit(self, _run, _binary, _platform):
        with patch.object(crassus_adapter.Path, "home", return_value=self.home):
            result = crassus_adapter.scan(str(self.trace))
        self.assertFalse(result.ok)
        self.assertEqual(result.error, "failed")

    def test_binary_is_local_only_and_installer_points_to_official_upstream(self):
        self.assertIn("Crassus.exe", LOCAL_ONLY_BINARIES)
        self.assertIn("https://github.com/vu-ls/Crassus/tree/main/binaries", installer._MANUAL_DOWNLOAD_URLS["Crassus.exe"])


if __name__ == "__main__":
    unittest.main()
