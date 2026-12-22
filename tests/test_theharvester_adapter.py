"""Regression tests for theHarvester's current JSONL report contract."""

import json
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from engine.adapters import theharvester_adapter
from parser.dictionary import parse
from gui.tool_operations import build_operation_intent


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


    def test_passive_source_and_limit_profiles_parse(self):
        source = parse("find emails for example.com using crtsh only")
        self.assertEqual(source.tool, "osint_scan")
        self.assertEqual(source.extra, {"sources": ["crtsh"]})
        limit = parse("find emails for example.com with a limit of 250 results")
        self.assertEqual(limit.extra, {"limit": 250})
        gui = build_operation_intent("osint_scan", "example.com", "Cert Spotter only")
        self.assertEqual(gui.extra, {"sources": ["certspotter"]})

    @patch("engine.adapters.theharvester_adapter.check_binary", return_value=True)
    @patch("engine.adapters.theharvester_adapter.run")
    def test_selected_passive_source_and_limit_are_allowlisted(self, mock_run, _check):
        mock_run.side_effect = self._mock_run_with_report([
            {"type": "summary", "evidence_status": "complete", "result_count": 0,
             "source_executions": [{"source": "crtsh", "status": "completed"}]},
        ])
        result = theharvester_adapter.scan(
            "example.com", options={"sources": ["crtsh"], "limit": 100}
        )
        self.assertTrue(result.ok)
        command = mock_run.call_args.args[0]
        self.assertEqual(command[command.index("-b") + 1], "crtsh")
        self.assertEqual(command[command.index("-l") + 1], "100")

    @patch("engine.adapters.theharvester_adapter.check_binary", return_value=True)
    @patch("engine.adapters.theharvester_adapter.run")
    def test_invalid_source_is_rejected_before_execution(self, mock_run, _check):
        result = theharvester_adapter.scan(
            "example.com", options={"sources": ["all"]}
        )
        self.assertFalse(result.ok)
        mock_run.assert_not_called()

if __name__ == "__main__":
    unittest.main()
