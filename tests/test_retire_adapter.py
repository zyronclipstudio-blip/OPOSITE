"""Tests for browser-free Retire.js website scanning."""

import json
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from engine.adapters import retire_adapter
from gui.tool_operations import build_operation_intent
from parser.dictionary import parse


class _Response:
    def __init__(self, body, url):
        self.body = body.encode("utf-8")
        self.url = url

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        return False

    def read(self, size=-1):
        return self.body if size < 0 else self.body[:size]

    def geturl(self):
        return self.url


class _Opener:
    def __init__(self, responses):
        self.responses = iter(responses)
        self.calls = []

    def open(self, request, timeout):
        self.calls.append((request, timeout))
        return next(self.responses)


class RetireAdapterTests(unittest.TestCase):
    def test_static_scripts_are_scanned_with_retire_cli(self):
        page = _Response(
            '<script src="/assets/app.js"></script><script>window.inline = true;</script>',
            "https://example.com/",
        )
        script = _Response("window.jQuery = '1.8.0';", "https://example.com/assets/app.js")
        report = {
            "data": [{
                "file": "external_000.js",
                "results": [{
                    "component": "jquery",
                    "version": "1.8.0",
                    "vulnerabilities": [{
                        "severity": "high",
                        "identifiers": {"CVE": ["CVE-2020-11022"]},
                    }],
                }],
            }]
        }
        process = SimpleNamespace(returncode=13, stdout=json.dumps(report), stderr="")
        with patch.object(retire_adapter, "check_binary", return_value=True), patch.object(
            retire_adapter, "build_opener", return_value=_Opener([page, script])
        ), patch.object(retire_adapter, "is_non_public_ip_target", return_value=False), patch.object(
            retire_adapter, "is_protected_target", return_value=False
        ), patch.object(retire_adapter, "run", return_value=process) as run:
            result = retire_adapter.scan("example.com")

        self.assertTrue(result.ok)
        self.assertIn("jquery@1.8.0", result.findings[0])
        self.assertIn("CVE-2020-11022", result.findings[0])
        command = run.call_args.args[0]
        self.assertEqual(command[0], "retire")
        self.assertEqual(command[command.index("--outputformat") + 1], "json")
        self.assertIn("--path", command)

    def test_sbom_uses_cyclonedx_16_and_parses_stderr_output(self):
        page = _Response('<script src="app.js"></script>', "https://example.com/")
        script = _Response("window.jQuery = '1.8.0';", "https://example.com/app.js")
        report = {
            "components": [{"name": "jquery", "version": "1.8.0"}],
            "vulnerabilities": [{"id": "CVE-2020-11022", "ratings": [{"severity": "high"}]}],
        }
        process = SimpleNamespace(returncode=13, stdout="", stderr=json.dumps(report))
        with patch.object(retire_adapter, "check_binary", return_value=True), patch.object(
            retire_adapter, "build_opener", return_value=_Opener([page, script])
        ), patch.object(retire_adapter, "is_non_public_ip_target", return_value=False), patch.object(
            retire_adapter, "is_protected_target", return_value=False
        ), patch.object(retire_adapter, "run", return_value=process) as run:
            result = retire_adapter.scan("https://example.com", options={"sbom": True})

        self.assertTrue(result.ok)
        self.assertIn("Component: jquery@1.8.0", result.findings)
        self.assertIn("CVE-2020-11022", result.findings[-1])
        command = run.call_args.args[0]
        self.assertEqual(command[command.index("--outputformat") + 1], "cyclonedxJSON1_6")

    def test_parser_and_gui_expose_sbom_operation(self):
        intent = parse("check example.com for vulnerable JavaScript libraries and generate an SBOM")
        self.assertEqual(intent.tool, "jslib_scan")
        self.assertEqual(intent.extra, {"sbom": True})
        gui = build_operation_intent("jslib_scan", "example.com", "Generate CycloneDX SBOM")
        self.assertEqual(gui.extra, {"sbom": True})

    def test_no_script_tags_returns_clear_limitation(self):
        page = _Response("<html><body>No script tags</body></html>", "https://example.com/")
        with patch.object(retire_adapter, "check_binary", return_value=True), patch.object(
            retire_adapter, "build_opener", return_value=_Opener([page])
        ), patch.object(retire_adapter, "is_non_public_ip_target", return_value=False), patch.object(
            retire_adapter, "is_protected_target", return_value=False
        ), patch.object(retire_adapter, "run") as run:
            result = retire_adapter.scan("example.com")
        self.assertTrue(result.ok)
        self.assertIn("Dynamic scripts are not evaluated", result.findings[0])
        run.assert_not_called()

    def test_private_target_is_blocked_before_fetch(self):
        with patch.object(retire_adapter, "check_binary", return_value=True), patch.object(
            retire_adapter, "is_non_public_ip_target", return_value=True
        ), patch.object(retire_adapter, "build_opener") as build_opener:
            result = retire_adapter.scan("http://127.0.0.1")
        self.assertFalse(result.ok)
        self.assertIn("private or protected", result.error)
        build_opener.assert_not_called()

    def test_missing_retire_binary_is_reported(self):
        with patch.object(retire_adapter, "check_binary", return_value=False):
            result = retire_adapter.scan("example.com")
        self.assertFalse(result.ok)
        self.assertIn("npm install -g retire", result.error)


if __name__ == "__main__":
    unittest.main()
