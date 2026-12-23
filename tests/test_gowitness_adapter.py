"""Gowitness v3 CLI and screenshot option tests."""
import unittest
from types import SimpleNamespace
from unittest.mock import patch
from engine.adapters import gowitness_adapter
from parser.dictionary import parse
from gui.tool_operations import build_operation_intent

class GowitnessOperationTests(unittest.TestCase):
    def test_parser_maps_full_page_and_png_modes(self):
        full = parse("take a full-page screenshot of example.com")
        self.assertEqual(full.tool, "screenshot_scan")
        self.assertEqual(full.extra, {"full_page": True})
        png = parse("take a PNG screenshot of example.com")
        self.assertEqual(png.extra, {"format": "png"})

    def test_gui_operation_uses_canonical_parser(self):
        intent = build_operation_intent("screenshot_scan", "example.com", "Full-page screenshot")
        self.assertEqual(intent.extra, {"full_page": True})

    def test_adapter_uses_gowitness_v3_and_gorod_driver(self):
        process = SimpleNamespace(returncode=0, stdout="screenshot captured", stderr="")
        with patch.object(gowitness_adapter, "check_binary", return_value=True), patch.object(gowitness_adapter.tempfile, "mkdtemp", return_value="/tmp/shot"), patch.object(gowitness_adapter.os, "listdir", return_value=["example.png"]), patch.object(gowitness_adapter, "run", return_value=process) as run:
            result = gowitness_adapter.scan("example.com", options={"format": "png", "full_page": True})
        self.assertTrue(result.ok)
        command = run.call_args.args[0]
        self.assertEqual(command[:4], ["gowitness", "scan", "single", "--url"])
        self.assertIn("https://example.com", command)
        self.assertEqual(command[command.index("--driver") + 1], "gorod")
        self.assertEqual(command[command.index("--screenshot-format") + 1], "png")
        self.assertIn("--screenshot-fullpage", command)
        self.assertIn("Screenshot saved: /tmp/shot/example.png", result.findings)

    def test_invalid_format_is_rejected_before_execution(self):
        with patch.object(gowitness_adapter, "check_binary", return_value=True), patch.object(gowitness_adapter, "run") as run:
            result = gowitness_adapter.scan("example.com", options={"format": "gif"})
        self.assertFalse(result.ok)
        run.assert_not_called()

if __name__ == "__main__":
    unittest.main()
