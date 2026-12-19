"""Regression tests for theHarvester's current JSONL report contract."""

import json
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from engine.adapters import theharvester_adapter


class TheHarvesterAdapterTests(unittest.TestCase):
    def _mock_run_with_report(self, records, returncode=0):
        def run(command, timeout):
            base_path = command[command.index("-f") + 1]
            with open(base_path + ".jsonl", "w", encoding="utf-8") as report:
                for record in records:
                    report.write(json.dumps(record) + "\n")
            return SimpleNamespace(returncode=returncode, stdout="scan output", stderr="")
        return run

    @patch("engine.adapters.theharvester_adapter.check_binary", return_value=True)
    @patch("engine.adapters.theharvester_adapter.run")
    def test_complete_jsonl_report_becomes_findings(self, mock_run, _check):
        mock_run.side_effect = self._mock_run_with_report([
            {"type": "summary", "evidence_status": "complete", "result_count": 1,
             "source_executions": [{"source": "crtsh", "status": "completed"}]},
            {"type": "hostname", "value": "www.example.com", "sources": ["crtsh"]},
        ])

        result = theharvester_adapter.scan("example.com")

        self.assertTrue(result.ok)
        command = mock_run.call_args.args[0]
        self.assertEqual(command[command.index("-b") + 1], "crtsh,certspotter")
        self.assertIn("hostname: www.example.com (sources: crtsh)", result.findings)
        self.assertEqual(result.raw_output, "scan output")

    @patch("engine.adapters.theharvester_adapter.check_binary", return_value=True)
    @patch("engine.adapters.theharvester_adapter.run")
    def test_partial_report_is_not_reported_as_success(self, mock_run, _check):
        mock_run.side_effect = self._mock_run_with_report([
            {"type": "summary", "evidence_status": "partial", "result_count": 1,
             "source_executions": [
                 {"source": "crtsh", "status": "completed"},
                 {"source": "commoncrawl", "status": "failed", "error_type": "timeout"},
             ]},
            {"type": "hostname", "value": "www.example.com", "sources": ["crtsh"]},
        ])

        result = theharvester_adapter.scan("example.com")

        self.assertFalse(result.ok)
        self.assertIn("Evidence status: partial", result.findings)
        self.assertIn("Source incomplete: commoncrawl: timeout", result.findings)
        self.assertIn("incomplete evidence", result.error)

    @patch("engine.adapters.theharvester_adapter.check_binary", return_value=True)
    @patch("engine.adapters.theharvester_adapter.run")
    def test_missing_jsonl_report_is_a_failure(self, mock_run, _check):
        mock_run.return_value = SimpleNamespace(returncode=0, stdout="scan output", stderr="")

        result = theharvester_adapter.scan("example.com")

        self.assertFalse(result.ok)
        self.assertIn("JSONL report", result.error)


if __name__ == "__main__":
    unittest.main()
