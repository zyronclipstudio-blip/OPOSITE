"""Tests for WAFW00F find-all signature mode."""
import unittest
from types import SimpleNamespace
from unittest.mock import patch
from engine.adapters import wafw00f_adapter
from parser.dictionary import parse
from gui.tool_operations import build_operation_intent

class Wafw00fOperationTests(unittest.TestCase):
    def test_parser_and_gui_map_find_all(self):
        intent = parse("detect all WAFs for example.com")
        self.assertEqual(intent.tool, "waf_scan")
        self.assertEqual(intent.extra, {"find_all": True})
        gui = build_operation_intent("waf_scan", "example.com", "Find all matching WAFs")
        self.assertEqual(gui.extra, {"find_all": True})

    def test_adapter_adds_documented_flag(self):
        process = SimpleNamespace(returncode=0, stdout="The site is behind Cloudflare", stderr="")
        with patch.object(wafw00f_adapter, "check_binary", return_value=True), patch.object(wafw00f_adapter, "run", return_value=process) as run:
            result = wafw00f_adapter.scan("example.com", options={"find_all": True})
        self.assertTrue(result.ok)
        self.assertEqual(run.call_args.args[0], ["wafw00f", "https://example.com", "--findall"])

    def test_invalid_option_type_is_rejected(self):
        with patch.object(wafw00f_adapter, "check_binary", return_value=True), patch.object(wafw00f_adapter, "run") as run:
            result = wafw00f_adapter.scan("example.com", options={"find_all": "yes"})
        self.assertFalse(result.ok)
        run.assert_not_called()

if __name__ == "__main__":
    unittest.main()
