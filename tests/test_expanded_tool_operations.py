"""Tests for explicitly supported English-command operation profiles."""

import json
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from parser.dictionary import parse
from engine.adapters import (
    bandit_adapter,
    httpx_adapter,
    katana_adapter,
    nuclei_adapter,
    trivy_adapter,
    whatweb_adapter,
)


class ExpandedOperationParserTests(unittest.TestCase):
    def test_nuclei_severity_and_tag_profiles(self):
        high = parse("check example.com for high severity vulnerabilities")
        self.assertEqual(high.tool, "vuln_scan")
        self.assertEqual(high.extra, {"severity": "high"})

        cves = parse("check example.com for cve vulnerabilities")
        self.assertEqual(cves.extra, {"tags": ["cves"]})

        misconfig = parse("check example.com for misconfiguration templates")
        self.assertEqual(misconfig.extra, {"tags": ["misconfig"]})

    def test_httpx_optional_probe_profiles(self):
        for phrase, key in (
            ("probe example.com and include content length", "content_length"),
            ("probe example.com and include content type", "content_type"),
            ("probe example.com and include response time", "response_time"),
            ("probe example.com and include redirect location", "redirect_location"),
        ):
            with self.subTest(phrase=phrase):
                intent = parse(phrase)
                self.assertEqual(intent.tool, "probe_scan")
                self.assertEqual(intent.extra, {"probes": [key]})

    def test_katana_depth_and_crawl_features(self):
        depth = parse("crawl example.com to depth 4")
        self.assertEqual(depth.extra, {"depth": 4})

        javascript = parse("crawl example.com and include javascript endpoints")
        self.assertEqual(javascript.extra, {"javascript": True})

        known_files = parse("crawl example.com and include robots.txt")
        self.assertEqual(known_files.extra, {"known_files": True})

        self.assertIsNone(parse("crawl example.com to depth 5"))

    def test_whatweb_low_impact_profile(self):
        intent = parse("identify technology on example.com using a low-impact request")
        self.assertEqual(intent.tool, "tech_scan")
        self.assertEqual(intent.extra, {"aggression": 1})

    def test_bandit_severity_and_confidence_filters(self):
        severity = parse("scan python code at ./project and show high severity findings")
        self.assertEqual(severity.tool, "python_code_scan")
        self.assertEqual(severity.extra, {"severity": "high"})

        confidence = parse("scan python code at ./project and show high confidence findings")
        self.assertEqual(confidence.extra, {"confidence": "high"})

    def test_trivy_scanner_categories(self):
        misconfig = parse("scan the container image nginx:latest for misconfigurations")
        self.assertEqual(misconfig.tool, "container_scan")
        self.assertEqual(misconfig.extra, {"scanners": ["misconfig"]})

        combined = parse("scan the container image nginx:latest for misconfigurations and secrets")
        self.assertEqual(combined.extra, {"scanners": ["misconfig", "secret"]})


class ExpandedAdapterCommandTests(unittest.TestCase):
    def _process(self, stdout=""):
        return SimpleNamespace(returncode=0, stdout=stdout, stderr="")

    def test_nuclei_uses_allowlisted_tags_and_severity(self):
        with patch.object(nuclei_adapter, "check_binary", return_value=True), patch.object(
            nuclei_adapter, "run", return_value=self._process()
        ) as run:
            result = nuclei_adapter.scan(
                "example.com",
                options={"tags": ["cves", "misconfig"], "severity": "high"},
            )
        self.assertTrue(result.ok)
        command = run.call_args.args[0]
        self.assertIn("-tags", command)
        self.assertIn("cves,misconfig", command)
        self.assertIn("-severity", command)
        self.assertIn("high", command)

    def test_nuclei_rejects_unlisted_tags(self):
        with patch.object(nuclei_adapter, "check_binary", return_value=True), patch.object(
            nuclei_adapter, "run"
        ) as run:
            result = nuclei_adapter.scan("example.com", options={"tags": ["arbitrary-raw-flag"]})
        self.assertFalse(result.ok)
        run.assert_not_called()

    def test_httpx_adds_only_selected_response_probes(self):
        with patch.object(httpx_adapter, "check_binary", return_value=True), patch.object(
            httpx_adapter, "run", return_value=self._process()
        ) as run:
            result = httpx_adapter.scan(
                "example.com",
                options={"probes": ["content_length", "response_time"]},
            )
        self.assertTrue(result.ok)
        command = run.call_args.args[0]
        self.assertIn("-content-length", command)
        self.assertIn("-response-time", command)
        self.assertNotIn("-location", command)

    def test_katana_depth_and_scope_safe_features(self):
        with patch.object(katana_adapter, "check_binary", return_value=True), patch.object(
            katana_adapter, "run", return_value=self._process()
        ) as run:
            result = katana_adapter.scan(
                "example.com",
                options={"depth": 4, "javascript": True, "known_files": True},
            )
        self.assertTrue(result.ok)
        command = run.call_args.args[0]
        self.assertIn("-d", command)
        self.assertIn("4", command)
        self.assertIn("-jc", command)
        self.assertIn("-kf", command)
        self.assertIn("robotstxt,sitemapxml", command)
        self.assertNotIn("-ns", command)

    def test_whatweb_low_impact_uses_single_request_profile(self):
        with patch.object(whatweb_adapter, "check_binary", return_value=True), patch.object(
            whatweb_adapter, "run", return_value=self._process()
        ) as run:
            result = whatweb_adapter.scan("example.com", options={"aggression": 1})
        self.assertTrue(result.ok)
        self.assertEqual(run.call_args.args[0][run.call_args.args[0].index("-a") + 1], "1")

    def test_bandit_passes_severity_and_confidence_filters(self):
        with patch.object(bandit_adapter, "check_binary", return_value=True), patch.object(
            bandit_adapter.os.path, "exists", return_value=True
        ), patch.object(bandit_adapter, "run", return_value=self._process('{"results": []}')) as run:
            result = bandit_adapter.scan("./project", options={"severity": "high", "confidence": "medium"})
        self.assertTrue(result.ok)
        command = run.call_args.args[0]
        self.assertIn("--severity-level", command)
        self.assertIn("high", command)
        self.assertIn("--confidence-level", command)
        self.assertIn("medium", command)

    def test_trivy_scans_selected_categories_without_printing_secret_values(self):
        payload = {
            "Results": [{
                "Vulnerabilities": [],
                "Misconfigurations": [{"ID": "AVD-TEST-001", "Severity": "HIGH", "Title": "Public access"}],
                "Secrets": [{"RuleID": "generic-secret", "Severity": "HIGH", "Title": "Generic secret", "Match": "SHOULD_NOT_LEAK"}],
                "Licenses": [],
            }]
        }
        with patch.object(trivy_adapter, "check_binary", return_value=True), patch.object(
            trivy_adapter, "run", return_value=self._process(json.dumps(payload))
        ) as run:
            result = trivy_adapter.scan("nginx:latest", options={"scanners": ["misconfig", "secret"]})
        self.assertTrue(result.ok)
        self.assertIn("--scanners", run.call_args.args[0])
        self.assertIn("misconfig,secret", run.call_args.args[0])
        self.assertTrue(any("AVD-TEST-001" in item for item in result.findings))
        self.assertTrue(any("generic-secret" in item for item in result.findings))
        self.assertNotIn("SHOULD_NOT_LEAK", str(result.findings))


if __name__ == "__main__":
    unittest.main()
