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

    def test_vulnerabilities_are_a_successful_scan_but_scanner_errors_are_not(self):
        vulnerable = {
            "results": [{
                "source": {"path": "package-lock.json"},
                "packages": [{
                    "package": {"name": "fixture-package", "version": "1.0.0"},
                    "vulnerabilities": [{"id": "OPOSITE-LAB-OSV-0001"}],
                }],
            }],
        }
        with (
            patch.object(osvscanner_adapter, "check_binary", return_value=True),
            patch.object(osvscanner_adapter.os.path, "isdir", return_value=True),
            patch.object(
                osvscanner_adapter, "run",
                return_value=SimpleNamespace(returncode=1, stdout=__import__("json").dumps(vulnerable), stderr=""),
            ) as run,
        ):
            result = osvscanner_adapter.scan("./fixture")
        self.assertTrue(result.ok)
        self.assertTrue(any("OPOSITE-LAB-OSV-0001" in item for item in result.findings))
        self.assertEqual(run.call_args.args[0], [
            "osv-scanner", "scan", "source", "--format", "json", "-r", "./fixture"
        ])

        for code in (2, 127, 128, 129):
            with (
                self.subTest(exit_code=code),
                patch.object(osvscanner_adapter, "check_binary", return_value=True),
                patch.object(osvscanner_adapter.os.path, "isdir", return_value=True),
                patch.object(
                    osvscanner_adapter, "run",
                    return_value=SimpleNamespace(returncode=code, stdout='{"results": []}', stderr="fixture scanner error"),
                ),
            ):
                failed = osvscanner_adapter.scan("./fixture")
                self.assertFalse(failed.ok)
                self.assertIn("fixture scanner error", failed.error)

    def test_invalid_json_and_inconsistent_vulnerability_exit_are_failures(self):
        with (
            patch.object(osvscanner_adapter, "check_binary", return_value=True),
            patch.object(osvscanner_adapter.os.path, "isdir", return_value=True),
            patch.object(
                osvscanner_adapter, "run",
                return_value=SimpleNamespace(returncode=0, stdout="not-json", stderr=""),
            ),
        ):
            invalid = osvscanner_adapter.scan("./fixture")
        self.assertFalse(invalid.ok)
        self.assertIn("invalid JSON", invalid.error)

        with (
            patch.object(osvscanner_adapter, "check_binary", return_value=True),
            patch.object(osvscanner_adapter.os.path, "isdir", return_value=True),
            patch.object(
                osvscanner_adapter, "run",
                return_value=SimpleNamespace(returncode=1, stdout='{"results": []}', stderr=""),
            ),
        ):
            inconsistent = osvscanner_adapter.scan("./fixture")
        self.assertFalse(inconsistent.ok)
        self.assertIn("no vulnerability findings", inconsistent.error)

    def test_invalid_mode_is_rejected(self):
        with patch.object(osvscanner_adapter, "check_binary", return_value=True), patch.object(osvscanner_adapter, "run") as run:
            result = osvscanner_adapter.scan("./project", options={"mode": "fix"})
        self.assertFalse(result.ok)
        run.assert_not_called()

if __name__ == "__main__":
    unittest.main()
