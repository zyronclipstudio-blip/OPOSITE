"""Regression tests for DNSX record-query and Semgrep ruleset profiles."""

import unittest
from types import SimpleNamespace
from unittest.mock import patch

from parser.dictionary import parse
from engine.adapters import dnsx_adapter, semgrep_adapter


class DnsxSemgrepParserTests(unittest.TestCase):
    def test_dns_record_type_selection(self):
        intent = parse("look up A and MX DNS records for example.com")
        self.assertEqual(intent.tool, "dns_toolkit_scan")
        self.assertEqual(intent.extra, {"record_types": ["a", "mx"]})

        extended = parse("look up SRV and SOA records for example.com")
        self.assertEqual(extended.extra, {"record_types": ["srv", "soa"]})

    def test_dns_rate_limit(self):
        intent = parse("look up all dns records for example.com at 25 queries per second")
        self.assertEqual(intent.tool, "dns_toolkit_scan")
        self.assertEqual(intent.extra, {"rate_limit": 25})

        self.assertIsNone(parse("look up all dns records for example.com at 500 queries per second"))

    def test_semgrep_ruleset_selection(self):
        cases = (
            ("scan my code at ./project with security audit rules", "security-audit"),
            ("scan my code at ./project with owasp top ten rules", "owasp-top-ten"),
            ("scan my code at ./project with secrets rules", "secrets"),
            ("scan my code at ./project with default rules", "default"),
        )
        for phrase, expected in cases:
            with self.subTest(phrase=phrase):
                intent = parse(phrase)
                self.assertEqual(intent.tool, "code_scan")
                self.assertEqual(intent.extra, {"rule_sets": [expected]})


class DnsxSemgrepAdapterTests(unittest.TestCase):
    @staticmethod
    def process(stdout=""):
        return SimpleNamespace(returncode=0, stdout=stdout, stderr="")

    def test_dnsx_default_query_is_unchanged(self):
        with patch.object(dnsx_adapter, "check_binary", return_value=True), patch.object(
            dnsx_adapter, "run", return_value=self.process("A example.com 192.0.2.1")
        ) as run:
            result = dnsx_adapter.scan("example.com")
        self.assertTrue(result.ok)
        self.assertEqual(
            run.call_args.args[0],
            ["dnsx", "-a", "-aaaa", "-cname", "-mx", "-txt", "-ns", "-resp", "-silent"],
        )
        self.assertEqual(run.call_args.kwargs["input_text"], "example.com\n")

    def test_dnsx_selected_record_types_and_rate_are_allowlisted(self):
        with patch.object(dnsx_adapter, "check_binary", return_value=True), patch.object(
            dnsx_adapter, "run", return_value=self.process()
        ) as run:
            result = dnsx_adapter.scan(
                "example.com",
                options={"record_types": ["srv", "soa"], "rate_limit": 25},
            )
        self.assertTrue(result.ok)
        self.assertEqual(run.call_args.args[0], ["dnsx", "-srv", "-soa", "-resp", "-silent", "-rl", "25"])

    def test_dnsx_rejects_unsafe_record_types(self):
        with patch.object(dnsx_adapter, "check_binary", return_value=True), patch.object(
            dnsx_adapter, "run"
        ) as run:
            result = dnsx_adapter.scan("example.com", options={"record_types": ["axfr"]})
        self.assertFalse(result.ok)
        run.assert_not_called()

    def test_semgrep_rule_sets_use_separate_config_arguments(self):
        with patch.object(semgrep_adapter, "check_binary", return_value=True), patch.object(
            semgrep_adapter.os.path, "exists", return_value=True
        ), patch.object(semgrep_adapter, "run", return_value=self.process('{"results": []}')) as run:
            result = semgrep_adapter.scan("./project", options={"rule_sets": ["security-audit", "secrets"]})
        self.assertTrue(result.ok)
        command = run.call_args.args[0]
        self.assertEqual(
            command,
            [
                "semgrep", "--config", "p/security-audit",
                "--config", "p/secrets", "--json", "--quiet", "./project",
            ],
        )

    def test_semgrep_rejects_unlisted_rulesets(self):
        with patch.object(semgrep_adapter, "check_binary", return_value=True), patch.object(
            semgrep_adapter.os.path, "exists", return_value=True
        ), patch.object(semgrep_adapter, "run") as run:
            result = semgrep_adapter.scan("./project", options={"rule_sets": ["--help"]})
        self.assertFalse(result.ok)
        run.assert_not_called()


if __name__ == "__main__":
    unittest.main()
