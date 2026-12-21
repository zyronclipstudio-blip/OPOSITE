"""Regression tests for uploaded-repository Gitleaks execution."""

import json
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from engine.adapters.gitleaks_adapter import scan


def test_gitleaks_scans_uploaded_repo_and_reads_report(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / ".git").mkdir()

    def fake_run(command, timeout):
        report_path = Path(command[command.index("--report-path") + 1])
        report_path.write_text(
            json.dumps([{"RuleID": "test-key", "File": "app.py", "StartLine": 7}]),
            encoding="utf-8",
        )
        return SimpleNamespace(returncode=1, stdout="", stderr="")

    with patch("engine.adapters.gitleaks_adapter.check_binary", return_value=True), patch(
        "engine.adapters.gitleaks_adapter.run", side_effect=fake_run
    ) as mocked_run:
        result = scan(str(repo))

    assert result.ok is True
    assert result.findings == [{"rule": "test-key", "file": "app.py", "line": 7}]
    command = mocked_run.call_args.args[0]
    assert "--no-git" not in command
    assert not Path(command[command.index("--report-path") + 1]).exists()


def test_gitleaks_uses_no_git_for_uploaded_source_without_git_metadata(tmp_path):
    repo = tmp_path / "source"
    repo.mkdir()

    def fake_run(command, timeout):
        Path(command[command.index("--report-path") + 1]).write_text("[]", encoding="utf-8")
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    with patch("engine.adapters.gitleaks_adapter.check_binary", return_value=True), patch(
        "engine.adapters.gitleaks_adapter.run", side_effect=fake_run
    ) as mocked_run:
        result = scan(str(repo))

    assert result.ok is True
    assert "--no-git" in mocked_run.call_args.args[0]
