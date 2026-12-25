"""Tests for local and hosted ParamSpider isolation."""
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from engine.adapters import paramspider_adapter


class ParamSpiderAdapterTests(unittest.TestCase):
    @patch("engine.adapters.paramspider_adapter.check_binary", return_value=True)
    @patch("engine.adapters.paramspider_adapter.run")
    @patch("engine.adapters.paramspider_adapter.base._LOCAL_ONLY_MODE", False)
    def test_hosted_mode_uses_isolated_worker_and_returns_findings(self, _local, mock_run, _check):
        import json

        report = {
            "returncode": 0,
            "stdout": "scan complete",
            "stderr": "",
            "findings": ["https://example.com/item?id=FUZZ"],
            "timed_out": False,
        }
        mock_run.return_value = SimpleNamespace(returncode=0, stdout=json.dumps(report), stderr="")
        result = paramspider_adapter.scan("example.com")
        self.assertTrue(result.ok)
        self.assertEqual(result.findings, report["findings"])
        self.assertEqual(mock_run.call_args.args[0], ["paramspider-isolated", "-d", "example.com"])

    @patch("engine.adapters.paramspider_adapter.check_binary", return_value=True)
    @patch("engine.adapters.paramspider_adapter.run")
    @patch("engine.adapters.paramspider_adapter.base._LOCAL_ONLY_MODE", False)
    def test_hosted_timeout_is_reported(self, _local, mock_run, _check):
        import json

        report = {"returncode": 124, "stdout": "", "stderr": "", "findings": [], "timed_out": True}
        mock_run.return_value = SimpleNamespace(returncode=124, stdout=json.dumps(report), stderr="")
        result = paramspider_adapter.scan("example.com")
        self.assertFalse(result.ok)
        self.assertIn("50 seconds", result.error)

    @patch("engine.adapters.paramspider_adapter.check_binary", return_value=True)
    @patch("engine.adapters.paramspider_adapter.run")
    @patch("engine.adapters.paramspider_adapter.base._LOCAL_ONLY_MODE", False)
    def test_invalid_hosted_worker_response_is_not_success(self, _local, mock_run, _check):
        mock_run.return_value = SimpleNamespace(returncode=0, stdout="not json", stderr="")
        result = paramspider_adapter.scan("example.com")
        self.assertFalse(result.ok)
        self.assertIn("invalid isolated result", result.error)

    @patch("engine.adapters.paramspider_adapter.check_binary", return_value=False)
    @patch("engine.adapters.paramspider_adapter.base._LOCAL_ONLY_MODE", False)
    def test_missing_hosted_wrapper_is_reported(self, _local, _check):
        result = paramspider_adapter.scan("example.com")
        self.assertFalse(result.ok)
        self.assertIn("isolated ParamSpider worker", result.error)

    @patch("engine.adapters.paramspider_adapter.check_binary", return_value=True)
    @patch("engine.adapters.paramspider_adapter.base._LOCAL_ONLY_MODE", True)
    def test_local_mode_runs_paramspider_in_private_temporary_directory(self, _local, _check):
        from engine import installer

        seen = {}

        def fake_run(command, **kwargs):
            workdir = kwargs["cwd"]
            self.assertTrue(os.path.isdir(workdir))
            self.assertTrue(Path(workdir).name.startswith("oposite-paramspider-"))
            self.assertEqual(command, ["paramspider", "-d", "example.com"])
            results = Path(workdir) / "results"
            results.mkdir()
            (results / "example.com.txt").write_text(
                "https://example.com/item?id=FUZZ\n", encoding="utf-8"
            )
            seen["workdir"] = workdir
            return SimpleNamespace(returncode=0, stdout="scan complete", stderr="")

        with patch.object(installer, "RESOLVED_COMMANDS", {"paramspider": ["paramspider"]}), patch.object(
            paramspider_adapter.subprocess, "run", side_effect=fake_run
        ):
            result = paramspider_adapter.scan("https://example.com/path")

        self.assertTrue(result.ok)
        self.assertEqual(result.findings, ["https://example.com/item?id=FUZZ"])
        self.assertFalse(os.path.exists(seen["workdir"]))

    @patch("engine.adapters.paramspider_adapter.check_binary", return_value=True)
    @patch("engine.adapters.paramspider_adapter.base._LOCAL_ONLY_MODE", True)
    def test_local_mode_rejects_invalid_target_before_running(self, _local, _check):
        with patch.object(paramspider_adapter.subprocess, "run") as run:
            result = paramspider_adapter.scan("https://bad host.example/path")
        self.assertFalse(result.ok)
        self.assertIn("valid domain", result.error)
        run.assert_not_called()

    @patch("engine.adapters.paramspider_adapter.check_binary", return_value=True)
    @patch("engine.adapters.paramspider_adapter.base._LOCAL_ONLY_MODE", True)
    def test_local_mode_reports_timeout(self, _local, _check):
        with patch.object(
            paramspider_adapter.subprocess,
            "run",
            side_effect=subprocess.TimeoutExpired(["paramspider"], 50, output=b"partial"),
        ):
            result = paramspider_adapter.scan("example.com")
        self.assertFalse(result.ok)
        self.assertIn("50 seconds", result.error)


if __name__ == "__main__":
    unittest.main()
