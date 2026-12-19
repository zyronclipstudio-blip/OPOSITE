"""Regression tests for the current Mozilla Observatory CLI contract."""

import json
from types import SimpleNamespace
from unittest.mock import patch

from engine.adapters import observatory_adapter


@patch("engine.adapters.observatory_adapter.check_binary", return_value=True)
@patch("engine.adapters.observatory_adapter.run")
def test_observatory_uses_supported_cli_and_parses_nested_result(mock_run, _mock_check):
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
    assert result.ok is True
    assert "Grade: A+ (score: 105)" in result.findings
    assert "Failed: content-security-policy" in result.findings


@patch("engine.adapters.observatory_adapter.check_binary", return_value=True)
@patch("engine.adapters.observatory_adapter.run")
def test_observatory_keeps_legacy_flat_result_compatibility(mock_run, _mock_check):
    mock_run.return_value = SimpleNamespace(
        returncode=0,
        stdout=json.dumps({"grade": "B", "score": 80, "tests": {}}),
        stderr="",
    )

    result = observatory_adapter.scan("example.com")

    assert result.ok is True
    assert "Grade: B (score: 80)" in result.findings
