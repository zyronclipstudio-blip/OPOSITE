"""Brakeman confidence-level operation profile regression tests."""

import unittest
from types import SimpleNamespace
from unittest.mock import patch

from parser.dictionary import parse
from engine.adapters import brakeman_adapter
from engine.registry import _OPTION_CAPABLE_TOOLS
from gui.tool_operations import build_operation_intent


class BrakemanOperationTests(unittest.TestCase):
    def test_parser_maps_confidence_levels(self):
        for level in ("high", "medium", "low"):
            intent = parse(f"check my ruby code at ./app and show {level} confidence findings")
            self.assertEqual(intent.tool, "ruby_code_scan")
            self.assertEqual(intent.extra, {"confidence": level})

    def test_gui_operation_uses_canonical_parser(self):
        intent = build_operation_intent("ruby_code_scan", "./app", "High confidence findings")
        self.assertEqual(intent.extra, {"confidence": "high"})

    def test_adapter_preserves_default_and_maps_confidence(self):
        process = SimpleNamespace(returncode=0, stdout='{"warnings": []}', stderr="")
        with patch.object(brakeman_adapter, "check_binary", return_value=True), patch.object(brakeman_adapter.os.path, "isdir", return_value=True), patch.object(brakeman_adapter, "run", return_value=process) as run:
            result = brakeman_adapter.scan("./app")
        self.assertTrue(result.ok)
        self.assertEqual(run.call_args.args[0], ["brakeman", "-f", "json", "./app"])
        with patch.object(brakeman_adapter, "check_binary", return_value=True), patch.object(brakeman_adapter.os.path, "isdir", return_value=True), patch.object(brakeman_adapter, "run", return_value=process) as run:
            result = brakeman_adapter.scan("./app", options={"confidence": "high"})
        self.assertTrue(result.ok)
        self.assertEqual(run.call_args.args[0], ["brakeman", "-f", "json", "-w", "1", "./app"])

    def test_unknown_options_are_rejected_before_execution(self):
        with patch.object(brakeman_adapter, "check_binary", return_value=True), patch.object(brakeman_adapter.os.path, "isdir", return_value=True), patch.object(brakeman_adapter, "run") as run:
            result = brakeman_adapter.scan("./app", options={"raw_args": ["--help"]})
        self.assertFalse(result.ok)
        run.assert_not_called()

    def test_registry_allows_profile(self):
        self.assertIn("ruby_code_scan", _OPTION_CAPABLE_TOOLS)


if __name__ == "__main__":
    unittest.main()
