"""CloudBrute adapter tests for bounded provider/mode execution."""
import os
import unittest
from types import SimpleNamespace
from unittest.mock import patch
from engine.adapters import cloudbrute_adapter
from parser.dictionary import parse
from gui.tool_operations import build_operation_intent

class CloudBruteOperationTests(unittest.TestCase):
    def test_parser_maps_app_mode_and_cloud_provider(self):
        app = parse("find cloud apps for example.com")
        self.assertEqual(app.tool, "cloud_bucket_scan")
        self.assertEqual(app.extra, {"mode": "app"})
        aws = parse("find AWS cloud storage for example.com")
        self.assertEqual(aws.extra, {"provider": "amazon"})
        azure = parse("find Azure cloud storage for example.com")
        self.assertEqual(azure.extra, {"provider": "microsoft"})

    def test_gui_operation_uses_canonical_parser(self):
        intent = build_operation_intent("cloud_bucket_scan", "example.com", "Google only")
        self.assertEqual(intent.extra, {"provider": "google"})

    def test_adapter_uses_wordlist_config_and_bounded_defaults(self):
        process = SimpleNamespace(returncode=0, stdout="bucket found", stderr="")
        with patch.object(cloudbrute_adapter, "check_binary", return_value=True), patch.object(cloudbrute_adapter, "run", return_value=process) as run:
            result = cloudbrute_adapter.scan("example.com", options={"provider": "amazon"})
        self.assertTrue(result.ok)
        command = run.call_args.args[0]
        self.assertEqual(command[:5], ["cloudbrute", "-d", "example.com", "-k", "example.com"])
        self.assertIn("/opt/cloudbrute/data/storage_small.txt", command)
        self.assertIn("/opt/cloudbrute/config", command)
        self.assertEqual(command[command.index("-m") + 1], "storage")
        self.assertEqual(command[command.index("-c") + 1], "amazon")
        self.assertEqual(command[command.index("-t") + 1], "10")
        self.assertEqual(command[command.index("-T") + 1], "5")
        self.assertIn("bucket found", result.findings)
        output_path = command[command.index("-o") + 1]
        self.assertFalse(os.path.exists(output_path))

    def test_invalid_provider_is_rejected_before_execution(self):
        with patch.object(cloudbrute_adapter, "check_binary", return_value=True), patch.object(cloudbrute_adapter, "run") as run:
            result = cloudbrute_adapter.scan("example.com", options={"provider": "unknown"})
        self.assertFalse(result.ok)
        run.assert_not_called()

if __name__ == "__main__":
    unittest.main()
