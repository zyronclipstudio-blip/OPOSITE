"""Regression tests for uploaded-repository Gitleaks execution."""

import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from engine.adapters.gitleaks_adapter import scan


class GitleaksAdapterTests(unittest.TestCase):
    def test_gitleaks_scans_uploaded_repo_and_reads_report(self):
        with tempfile.TemporaryDirectory() as directory:
            repo = Path(directory) / "repo"
            repo.mkdir()
            (repo / ".git").mkdir()
            report_paths = []

            def fake_run(command, timeout):
                report_path = Path(command[command.index("--report-path") + 1])
                report_paths.append(report_path)
                report_path.write_text(
                    json.dumps([{"RuleID": "test-key", "File": "app.py", "StartLine": 7}]),
                    encoding="utf-8",
                )
                return SimpleNamespace(returncode=1, stdout="", stderr="")

            with patch("engine.adapters.gitleaks_adapter.check_binary", return_value=True), patch(
                "engine.adapters.gitleaks_adapter.run", side_effect=fake_run
            ) as mocked_run:
                result = scan(str(repo))

            self.assertTrue(result.ok)
            self.assertEqual(
                result.findings,
                [{"rule": "test-key", "file": "app.py", "line": 7}],
            )
            command = mocked_run.call_args.args[0]
            self.assertNotIn("--no-git", command)
            self.assertIn("--redact=100", command)
            self.assertNotIn("SecretValue", result.raw_output)
            self.assertFalse(report_paths[0].exists())

    def test_gitleaks_uses_no_git_for_uploaded_source_without_git_metadata(self):
        with tempfile.TemporaryDirectory() as directory:
            repo = Path(directory) / "source"
            repo.mkdir()
            report_paths = []

            def fake_run(command, timeout):
                report_path = Path(command[command.index("--report-path") + 1])
                report_paths.append(report_path)
                report_path.write_text("[]", encoding="utf-8")
                return SimpleNamespace(returncode=0, stdout="", stderr="")

            with patch("engine.adapters.gitleaks_adapter.check_binary", return_value=True), patch(
                "engine.adapters.gitleaks_adapter.run", side_effect=fake_run
            ) as mocked_run:
                result = scan(str(repo))

            self.assertTrue(result.ok)
            self.assertIn("--no-git", mocked_run.call_args.args[0])
            self.assertIn("--redact=100", mocked_run.call_args.args[0])
            self.assertFalse(report_paths[0].exists())
