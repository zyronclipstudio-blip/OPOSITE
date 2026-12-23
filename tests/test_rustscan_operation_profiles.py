"""Regression tests for RustScan's bounded port and batching controls."""

import unittest
from types import SimpleNamespace
from unittest.mock import patch

from parser.dictionary import parse
from engine.adapters import rustscan_adapter


class RustScanParserTests(unittest.TestCase):
    def test_explicit_ports_range_batch_and_ports_only_profiles(self):
        cases = (
            ("run an ultra-fast port scan on example.com for ports 22,80,443", {"ports": "22,80,443"}),
            ("run an ultra-fast port scan on example.com for port range 8000-9000", {"range": "8000-9000"}),
            ("run an ultra-fast port scan on example.com using 250 port batches", {"batch_size": 250}),
            ("run an ultra-fast port scan on example.com and only list open ports", {"ports_only": True}),
        )
        for phrase, expected in cases:
            with self.subTest(phrase=phrase):
                intent = parse(phrase)
                self.assertEqual(intent.tool, "ultra_fast_port_scan")
                self.assertEqual(intent.extra, expected)
                self.assertEqual(intent.risk, "active")

    def test_invalid_and_conflicting_port_requests_are_rejected(self):
        self.assertIsNone(parse("run an ultra-fast port scan on example.com for ports 80,80"))
        self.assertIsNone(parse("run an ultra-fast port scan on example.com for port range 9000-8000"))
        self.assertIsNone(parse("run an ultra-fast port scan on example.com for port range 1-9000"))


class RustScanAdapterTests(unittest.TestCase):
    @staticmethod
    def process(stdout="Open 127.0.0.1:80"):
        return SimpleNamespace(returncode=0, stdout=stdout, stderr="")

    def test_default_detailed_scan_is_unchanged(self):
        with patch.object(rustscan_adapter, "check_binary", return_value=True), patch.object(
            rustscan_adapter, "run", return_value=self.process("80/tcp open http")
        ) as run:
            result = rustscan_adapter.scan("example.com")
        self.assertTrue(result.ok)
        self.assertEqual(
            run.call_args.args[0],
            ["rustscan", "-a", "example.com", "-b", "500", "--", "-Pn", "-sV"],
        )
        self.assertEqual(run.call_args.kwargs["timeout"], 120)

    def test_explicit_ports_and_smaller_batch_translate_to_safe_args(self):
        with patch.object(rustscan_adapter, "check_binary", return_value=True), patch.object(
            rustscan_adapter, "run", return_value=self.process()
        ) as run:
            result = rustscan_adapter.scan(
                "example.com",
                options={"ports": "22,80,443", "batch_size": 250},
            )
        self.assertTrue(result.ok)
        self.assertEqual(
            run.call_args.args[0],
            ["rustscan", "-a", "example.com", "-b", "250", "-p", "22,80,443", "--", "-Pn", "-sV"],
        )
        self.assertEqual(run.call_args.kwargs["timeout"], 180)

    def test_ports_only_skips_secondary_nmap_and_extracts_greppable_output(self):
        with patch.object(rustscan_adapter, "check_binary", return_value=True), patch.object(
            rustscan_adapter, "run", return_value=self.process("Open 127.0.0.1:80")
        ) as run:
            result = rustscan_adapter.scan("example.com", options={"ports_only": True})
        self.assertTrue(result.ok)
        command = run.call_args.args[0]
        self.assertEqual(command, ["rustscan", "-a", "example.com", "-b", "500", "-g"])
        self.assertNotIn("--", command)
        self.assertTrue(any("Open 127.0.0.1:80" in finding for finding in result.findings))

    def test_invalid_values_are_rejected_without_running_rustscan(self):
        with patch.object(rustscan_adapter, "check_binary", return_value=True), patch.object(
            rustscan_adapter, "run"
        ) as run:
            invalid_ports = rustscan_adapter.scan("example.com", options={"ports": "80;touch /tmp/x"})
            invalid_range = rustscan_adapter.scan("example.com", options={"range": "1-9000"})
            invalid_batch = rustscan_adapter.scan("example.com", options={"batch_size": 25000})
        self.assertFalse(invalid_ports.ok)
        self.assertFalse(invalid_range.ok)
        self.assertFalse(invalid_batch.ok)
        run.assert_not_called()


if __name__ == "__main__":
    unittest.main()
