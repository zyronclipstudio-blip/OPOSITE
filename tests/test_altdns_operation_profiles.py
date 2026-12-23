"""AltDNS candidate-only permutation mode tests."""
import os
import unittest
from types import SimpleNamespace
from unittest.mock import patch
from engine.adapters import altdns_adapter
from parser.dictionary import parse
from gui.tool_operations import build_operation_intent

class AltDnsOperationTests(unittest.TestCase):
    def test_parser_and_gui_map_candidate_only_mode(self):
        intent = parse("generate subdomain permutations for example.com without resolving them")
        self.assertEqual(intent.tool, "subdomain_permutation_scan")
        self.assertEqual(intent.extra, {"resolve": False})
        gui = build_operation_intent("subdomain_permutation_scan", "example.com", "Generate candidates without DNS lookups")
        self.assertEqual(gui.extra, {"resolve": False})

    def test_candidate_only_mode_skips_dns_resolution_flags(self):
        input_file = "/tmp/altdns-seeds.txt"
        output_file = input_file + ".out"
        with patch.object(altdns_adapter, "check_binary", return_value=True), patch.object(altdns_adapter.tempfile, "NamedTemporaryFile") as temp, patch.object(altdns_adapter, "run", return_value=SimpleNamespace(returncode=0, stdout="", stderr="")) as run, patch.object(altdns_adapter.os.path, "exists", return_value=True), patch("builtins.open", unittest.mock.mock_open(read_data="dev.example.com\n")):
            temp.return_value.__enter__.return_value.name = input_file
            result = altdns_adapter.scan("example.com", options={"resolve": False})
        self.assertTrue(result.ok)
        command = run.call_args.args[0]
        self.assertEqual(command, ["altdns", "-i", input_file, "-o", output_file])

    def test_invalid_option_type_is_rejected(self):
        with patch.object(altdns_adapter, "check_binary", return_value=True), patch.object(altdns_adapter, "run") as run:
            result = altdns_adapter.scan("example.com", options={"resolve": "no"})
        self.assertFalse(result.ok)
        run.assert_not_called()

if __name__ == "__main__":
    unittest.main()
