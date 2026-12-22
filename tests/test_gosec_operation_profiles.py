"""Regression tests for GoSec's typed severity, confidence and coverage controls."""

import unittest
from types import SimpleNamespace
from unittest.mock import patch

from parser.dictionary import parse
from engine.adapters import gosec_adapter


class GoSecOperationParserTests(unittest.TestCase):
    def test_severity_and_confidence_filters(self):
        severity = parse("check my go code at ./project and show high severity findings")
        self.assertEqual(severity.tool, "go_code_scan")
        self.assertEqual(severity.extra, {"severity": "high"})

        confidence = parse("check my go code at ./project and show high confidence findings")
        self.assertEqual(confidence.extra, {"confidence": "high"})

    def test_source_coverage_options(self):
        tests = parse("check my go code at ./project and include tests")
        self.assertEqual(tests.extra, {"include_tests": True})

        generated = parse("check my go code at ./project and exclude generated code")
        self.assertEqual(generated.extra, {"exclude_generated": True})


class GoSecAdapterTests(unittest.TestCase):
    @staticmethod
    def process():
        return SimpleNamespace(returncode=0, stdout='{"Issues": []}', stderr="")

    def test_default_command_is_unchanged(self):
        with patch.object(gosec_adapter, "check_binary", return_value=True), patch.object(
            gosec_adapter.os.path, "isdir", return_value=True
        ), patch.object(gosec_adapter, "run", return_value=self.process()) as run:
            result = gosec_adapter.scan("./project")
        self.assertTrue(result.ok)
        self.assertEqual(run.call_args.args[0], ["gosec", "-fmt", "json", "./project/..."])

    def test_gosec_filters_and_coverage_flags(self):
        with patch.object(gosec_adapter, "check_binary", return_value=True), patch.object(
            gosec_adapter.os.path, "isdir", return_value=True
        ), patch.object(gosec_adapter, "run", return_value=self.process()) as run:
            result = gosec_adapter.scan(
                "./project",
                options={
                    "severity": "high",
                    "confidence": "medium",
                    "include_tests": True,
                    "exclude_generated": True,
                },
            )
        self.assertTrue(result.ok)
        self.assertEqual(
            run.call_args.args[0],
            [
                "gosec", "-fmt", "json", "-severity", "high",
                "-confidence", "medium", "-tests", "-exclude-generated",
                "./project/...",
            ],
        )

    def test_unknown_flags_are_rejected_before_execution(self):
        with patch.object(gosec_adapter, "check_binary", return_value=True), patch.object(
            gosec_adapter.os.path, "isdir", return_value=True
        ), patch.object(gosec_adapter, "run") as run:
            result = gosec_adapter.scan("./project", options={"extra_args": ["--help"]})
        self.assertFalse(result.ok)
        run.assert_not_called()


if __name__ == "__main__":
    unittest.main()
