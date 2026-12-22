"""Tests for passive dnstwist enrichment options."""
import json
import unittest
from types import SimpleNamespace
from unittest.mock import patch
from engine.adapters import dnstwist_adapter
from parser.dictionary import parse
from gui.tool_operations import build_operation_intent

class DnstwistOperationTests(unittest.TestCase):
    def test_parser_maps_whois_option(self):
        whois = parse("find lookalike domains for example.com with whois details")
        self.assertEqual(whois.extra, {"whois": True})


    def test_gui_operation_uses_canonical_parser(self):
        intent = build_operation_intent("typosquat_scan", "example.com", "Add WHOIS details")
        self.assertEqual(intent.extra, {"whois": True})

    def test_adapter_adds_only_requested_passive_flags(self):
        process = SimpleNamespace(returncode=0, stdout=json.dumps([{"domain": "examp1e.com", "fuzzer": "bitsquatting", "whois_registrar": "Example Registrar", "whois_created": "2020-01-01"}]), stderr="")
        with patch.object(dnstwist_adapter, "check_binary", return_value=True), patch.object(dnstwist_adapter, "run", return_value=process) as run:
            result = dnstwist_adapter.scan("example.com", options={"whois": True})
        self.assertTrue(result.ok)
        self.assertEqual(run.call_args.args[0], ["dnstwist", "--format", "json", "--registered", "--whois", "example.com"])
        self.assertIn("examp1e.com", result.findings[0])
        self.assertIn("Example Registrar", result.findings[0])
        self.assertIn("2020-01-01", result.findings[0])

    def test_invalid_option_type_is_rejected(self):
        with patch.object(dnstwist_adapter, "check_binary", return_value=True), patch.object(dnstwist_adapter, "run") as run:
            result = dnstwist_adapter.scan("example.com", options={"whois": "yes"})
        self.assertFalse(result.ok)
        run.assert_not_called()

if __name__ == "__main__":
    unittest.main()
