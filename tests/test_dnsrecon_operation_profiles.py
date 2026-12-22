"""Regression tests for DNSRecon's safe DNS record and resolver controls."""

import json
import os
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from parser.dictionary import parse
from engine.adapters import dnsrecon_adapter
from engine import registry


class DnsreconParserTests(unittest.TestCase):
    def test_record_and_certificate_transparency_profiles(self):
        srv = parse("check srv records for example.com")
        self.assertEqual(srv.tool, "dns_scan")
        self.assertEqual(srv.extra, {"type": "srv"})
        self.assertEqual(srv.risk, "passive")

        crt = parse("find subdomains for example.com using certificate transparency")
        self.assertEqual(crt.tool, "dns_scan")
        self.assertEqual(crt.extra, {"type": "crt"})

    def test_resolver_transport_and_timeout_profiles(self):
        cases = (
            ("check dns records for example.com using dns server 8.8.8.8", {"name_server": "8.8.8.8"}),
            ("check dns records for example.com over tcp", {"tcp": True}),
            ("check dns records for example.com with 2 threads", {"threads": 2}),
            ("check dns records for example.com with 3 second timeout", {"lifetime": 3}),
        )
        for phrase, expected in cases:
            with self.subTest(phrase=phrase):
                intent = parse(phrase)
                self.assertEqual(intent.tool, "dns_scan")
                self.assertEqual(intent.extra, expected)



    def test_registry_dispatches_typed_dns_options(self):
        captured = {}
        def fake_handler(target, options=None):
            captured["target"] = target
            captured["options"] = options
            return dnsrecon_adapter.ToolResult(tool="dns_scan", target=target, ok=True, raw_output="")

        with patch.dict(registry._REGISTRY, {"dns_scan": fake_handler}):
            result = registry.run("dns_scan", "example.com", {"type": "srv"})
        self.assertTrue(result.ok)
        self.assertEqual(captured, {"target": "example.com", "options": {"type": "srv"}})

class DnsreconAdapterTests(unittest.TestCase):
    @staticmethod
    def process(output_path):
        with open(output_path, "w", encoding="utf-8") as output:
            json.dump([{"type": "SRV", "name": "_sip._tcp.example.com", "target": "sip.example.com"}], output)
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    def test_default_standard_scan_is_explicit_and_temp_file_is_removed(self):
        captured = {}
        def fake_run(command, timeout):
            captured["command"] = command
            captured["timeout"] = timeout
            captured["output_path"] = command[command.index("-j") + 1]
            return self.process(captured["output_path"])

        with patch.object(dnsrecon_adapter, "check_binary", return_value=True), patch.object(
            dnsrecon_adapter, "run", side_effect=fake_run
        ):
            result = dnsrecon_adapter.scan("example.com")
        self.assertTrue(result.ok)
        self.assertEqual(
            captured["command"][:5],
            ["dnsrecon", "-d", "example.com", "-t", "std"],
        )
        self.assertEqual(captured["timeout"], 90)
        self.assertTrue(any("SRV:" in item for item in result.findings))
        self.assertFalse(os.path.exists(captured["output_path"]))

    def test_resolver_and_srv_profile_builds_allowlisted_arguments(self):
        captured = {}
        def fake_run(command, timeout):
            captured["command"] = command
            captured["timeout"] = timeout
            captured["output_path"] = command[command.index("-j") + 1]
            return self.process(captured["output_path"])

        with patch.object(dnsrecon_adapter, "check_binary", return_value=True), patch.object(
            dnsrecon_adapter, "run", side_effect=fake_run
        ):
            result = dnsrecon_adapter.scan(
                "example.com",
                options={"type": "srv", "name_server": "1.1.1.1", "tcp": True, "threads": 2, "lifetime": 3},
            )
        self.assertTrue(result.ok)
        command = captured["command"]
        self.assertEqual(command[command.index("-t") + 1], "srv")
        self.assertEqual(command[command.index("-n") + 1], "1.1.1.1")
        self.assertIn("--tcp", command)
        self.assertEqual(command[command.index("--threads") + 1], "2")
        self.assertEqual(command[command.index("--lifetime") + 1], "3")
        self.assertEqual(captured["timeout"], 120)

    def test_unapproved_scan_types_and_invalid_servers_are_rejected(self):
        with patch.object(dnsrecon_adapter, "check_binary", return_value=True), patch.object(
            dnsrecon_adapter, "run"
        ) as run:
            unsafe_type = dnsrecon_adapter.scan("example.com", options={"type": "axfr"})
            invalid_server = dnsrecon_adapter.scan("example.com", options={"name_server": "8.8.8.8;touch"})
        self.assertFalse(unsafe_type.ok)
        self.assertFalse(invalid_server.ok)
        run.assert_not_called()


if __name__ == "__main__":
    unittest.main()
