"""Cross-tool result display limits are safe and never alter scan arguments."""

import unittest
from unittest.mock import patch

from engine.adapters.base import ToolResult
from engine import registry
from gui.tool_operations import build_operation_intent, operation_labels
from parser.dictionary import parse


class ResultLimitOperationTests(unittest.TestCase):
    def test_parser_extracts_allowed_limit_without_changing_tool(self):
        intent = parse("check example.com for cors issues and limit findings to 25")
        self.assertIsNotNone(intent)
        self.assertEqual(intent.tool, "cors_scan")
        self.assertEqual(intent.extra["max_findings"], 25)

    def test_parser_rejects_unsupported_limit(self):
        self.assertIsNone(parse("check example.com for cors issues and limit findings to 11"))

    def test_gui_exposes_result_limit_for_single_mode_tool(self):
        self.assertIn("Limit findings to 50", operation_labels("cors_scan"))
        intent = build_operation_intent("cors_scan", "example.com", "Limit findings to 50")
        self.assertEqual(intent.extra, {"max_findings": 50})

    def test_registry_truncates_findings_without_passing_scanner_options(self):
        result = ToolResult(
            tool="corsy", target="example.com", ok=True, raw_output="complete",
            findings=[str(i) for i in range(80)],
        )
        with patch.dict(registry._REGISTRY, {"cors_scan": lambda target: result}):
            actual = registry.run("cors_scan", "example.com", {"max_findings": 25})
        self.assertEqual(len(actual.findings), 25)
        self.assertIn("Displayed at most 25 findings.", actual.raw_output)

    def test_registry_rejects_invalid_limit(self):
        with patch.dict(registry._REGISTRY, {"cors_scan": lambda target: self.fail("must not run")}):
            actual = registry.run("cors_scan", "example.com", {"max_findings": 11})
        self.assertFalse(actual.ok)
        self.assertIn("display limit", actual.error)


if __name__ == "__main__":
    unittest.main()
