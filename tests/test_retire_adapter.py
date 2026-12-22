"""Regression tests for the Retire.js website scanner executable."""
import json
import unittest
from types import SimpleNamespace
from unittest.mock import patch
from engine.adapters import retire_adapter
from parser.dictionary import parse
from gui.tool_operations import build_operation_intent

class RetireAdapterTests(unittest.TestCase):
    def test_uses_supported_site_scanner_cli(self):
        process = SimpleNamespace(returncode=0, stdout="Found jQuery 1.8.0", stderr="")
        with patch.object(retire_adapter, "check_binary", return_value=True), patch.object(retire_adapter, "run", return_value=process) as run:
            result = retire_adapter.scan("https://example.com")
        self.assertTrue(result.ok)
        self.assertEqual(run.call_args.args[0], ["retire-site-scanner", "https://example.com"])

    def test_adds_https_for_bare_domains(self):
        process = SimpleNamespace(returncode=0, stdout="", stderr="")
        with patch.object(retire_adapter, "check_binary", return_value=True), patch.object(retire_adapter, "run", return_value=process) as run:
            retire_adapter.scan("example.com")
        self.assertEqual(run.call_args.args[0], ["retire-site-scanner", "https://example.com"])

    def test_reports_missing_site_scanner_binary(self):
        with patch.object(retire_adapter, "check_binary", return_value=False):
            result = retire_adapter.scan("example.com")
        self.assertFalse(result.ok)
        self.assertIn("retire-site-scanner", result.error)

    def test_sbom_operation_parses_cyclonedx_output(self):
        report = {
            "components": [{"name": "jquery", "version": "1.8.0"}],
            "vulnerabilities": [{"id": "CVE-2020-11022", "ratings": [{"severity": "high"}]}],
        }
        process = SimpleNamespace(returncode=0, stdout=json.dumps(report), stderr="")
        with patch.object(retire_adapter, "check_binary", return_value=True), patch.object(retire_adapter, "run", return_value=process) as run:
            result = retire_adapter.scan("example.com", options={"sbom": True})
        self.assertTrue(result.ok)
        self.assertEqual(run.call_args.args[0], ["retire-site-scanner", "--sbom", "https://example.com"])
        self.assertIn("Component: jquery@1.8.0", result.findings)
        self.assertIn("CVE-2020-11022", result.findings[-1])

    def test_parser_and_gui_expose_sbom_operation(self):
        intent = parse("check example.com for vulnerable JavaScript libraries and generate an SBOM")
        self.assertEqual(intent.tool, "jslib_scan")
        self.assertEqual(intent.extra, {"sbom": True})
        gui = build_operation_intent("jslib_scan", "example.com", "Generate CycloneDX SBOM")
        self.assertEqual(gui.extra, {"sbom": True})

if __name__ == "__main__":
    unittest.main()
