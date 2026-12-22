"""SSH audit severity and port option tests."""
import unittest
from types import SimpleNamespace
from unittest.mock import patch
from engine.adapters import sshaudit_adapter
from parser.dictionary import parse
from gui.tool_operations import build_operation_intent

class SshAuditOperationTests(unittest.TestCase):
    def test_parser_and_gui_map_level_and_port(self):
        warnings = parse("audit ssh on example.com with warnings only")
        self.assertEqual(warnings.extra, {"level": "warn"})
        port = parse("audit ssh on port 2222 for example.com")
        self.assertEqual(port.extra, {"port": 2222})
        gui = build_operation_intent("ssh_audit_scan", "example.com", "Failures only")
        self.assertEqual(gui.extra, {"level": "fail"})

    def test_adapter_builds_documented_flags(self):
        process = SimpleNamespace(returncode=0, stdout="SSH-2.0-OpenSSH", stderr="")
        with patch.object(sshaudit_adapter, "check_binary", return_value=True), patch.object(sshaudit_adapter, "run", return_value=process) as run:
            result = sshaudit_adapter.scan("example.com", options={"level": "warn", "port": 2222})
        self.assertTrue(result.ok)
        self.assertEqual(run.call_args.args[0], ["ssh-audit", "--level", "warn", "--port", "2222", "example.com"])

    def test_invalid_port_is_rejected(self):
        with patch.object(sshaudit_adapter, "check_binary", return_value=True), patch.object(sshaudit_adapter, "run") as run:
            result = sshaudit_adapter.scan("example.com", options={"port": 70000})
        self.assertFalse(result.ok)
        run.assert_not_called()

if __name__ == "__main__":
    unittest.main()
