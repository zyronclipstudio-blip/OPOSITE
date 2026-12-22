"""OSV-Scanner explicit lockfile operation tests."""
import unittest
from types import SimpleNamespace
from unittest.mock import patch
from parser.dictionary import parse
from engine.adapters import osvscanner_adapter
from gui.tool_operations import build_operation_intent

class OsvScannerOperationTests(unittest.TestCase):
    def test_parser_and_gui_map_lockfile_mode(self):
        intent = parse("scan dependencies using lockfile at ./package-lock.json")
        self.assertEqual(intent.tool, "dependency_scan")
        self.assertEqual(intent.extra, {"mode": "lockfile"})
        gui = build_operation_intent("dependency_scan", "./package-lock.json", "Single lockfile scan")
        self.assertEqual(gui.extra, {"mode": "lockfile"})

    def test_lockfile_mode_uses_explicit_lockfile_flag(self):
        process = SimpleNamespace(returncode=0, stdout='{"results": []}', stderr="")
        with patch.object(osvscanner_adapter, "check_binary", return_value=True), patch.object(osvscanner_adapter.os.path, "isfile", return_value=True), patch.object(osvscanner_adapter, "run", return_value=process) as run:
            result = osvscanner_adapter.scan("./package-lock.json", options={"mode": "lockfile"})
        self.assertTrue(result.ok)
        self.assertEqual(run.call_args.args[0], ["osv-scanner", "scan", "source", "--format", "json", "-L", "./package-lock.json"])

    def test_invalid_mode_is_rejected(self):
        with patch.object(osvscanner_adapter, "check_binary", return_value=True), patch.object(osvscanner_adapter, "run") as run:
            result = osvscanner_adapter.scan("./project", options={"mode": "fix"})
        self.assertFalse(result.ok)
        run.assert_not_called()

if __name__ == "__main__":
    unittest.main()
