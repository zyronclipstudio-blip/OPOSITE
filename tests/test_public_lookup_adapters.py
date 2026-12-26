"""Regression tests for the built-in passive public lookup adapters."""

import json
import urllib.error
import unittest
from unittest.mock import patch

from engine.adapters import crtsh_adapter, internetdb_adapter


class _Response:
    def __init__(self, payload):
        self.payload = payload
    def __enter__(self):
        return self
    def __exit__(self, *_args):
        return False
    def read(self, *_args):
        if isinstance(self.payload, bytes):
            return self.payload
        return json.dumps(self.payload).encode("utf-8")


class InternetDBAdapterTests(unittest.TestCase):
    def test_public_ipv4_lookup_formats_existing_shodan_data(self):
        response = _Response({
            "ports": [80, 443], "vulns": ["CVE-2024-0001"],
            "hostnames": ["owned.example"], "tags": ["cloud"],
        })
        with patch.object(internetdb_adapter.urllib.request, "urlopen", return_value=response) as urlopen:
            result = internetdb_adapter.scan("8.8.8.8")
        self.assertTrue(result.ok)
        self.assertTrue(any("80, 443" in item for item in result.findings))
        self.assertTrue(any("CVE-2024-0001" in item for item in result.findings))
        self.assertEqual(urlopen.call_args.kwargs["timeout"], 15)

    def test_private_ip_is_rejected_before_external_request(self):
        with patch.object(internetdb_adapter.urllib.request, "urlopen") as urlopen:
            result = internetdb_adapter.scan("192.168.1.25")
        self.assertFalse(result.ok)
        self.assertIn("not sent to Shodan", result.error)
        urlopen.assert_not_called()

    def test_domain_resolving_to_private_ip_is_rejected(self):
        with patch.object(internetdb_adapter.socket, "gethostbyname", return_value="127.0.0.1"), patch.object(
            internetdb_adapter.urllib.request, "urlopen"
        ) as urlopen:
            result = internetdb_adapter.scan("internal.example")
        self.assertFalse(result.ok)
        self.assertIn("not sent to Shodan", result.error)
        urlopen.assert_not_called()

    def test_url_and_path_inputs_are_rejected(self):
        with patch.object(internetdb_adapter.urllib.request, "urlopen") as urlopen:
            result = internetdb_adapter.scan("https://example.com/path")
        self.assertFalse(result.ok)
        urlopen.assert_not_called()


class CertificateTransparencyAdapterTests(unittest.TestCase):
    def test_certificate_results_are_limited_to_the_requested_domain(self):
        response = _Response([
            {"name_value": "example.com\napi.example.com\nother.test\n*.wild.example.com"}
        ])
        with patch.object(crtsh_adapter.urllib.request, "urlopen", return_value=response):
            result = crtsh_adapter.scan("Example.com.")
        self.assertTrue(result.ok)
        self.assertEqual(result.findings, ["api.example.com", "example.com"])
        self.assertNotIn("other.test", result.findings)

    def test_url_ip_and_path_targets_are_rejected(self):
        for target in ("https://example.com", "8.8.8.8", "example.com/path"):
            with self.subTest(target=target), patch.object(
                crtsh_adapter.urllib.request, "urlopen"
            ) as urlopen:
                result = crtsh_adapter.scan(target)
                self.assertFalse(result.ok)
                urlopen.assert_not_called()

    def test_certspotter_fallback_is_used_after_crtsh_retries_fail(self):
        response = _Response([{"dns_names": ["example.com", "api.example.com", "outside.test"]}])
        failure = urllib.error.URLError("provider unavailable")
        with patch.object(
            crtsh_adapter.urllib.request, "urlopen",
            side_effect=[failure, failure, response],
        ) as urlopen, patch.object(crtsh_adapter.time, "sleep"):
            result = crtsh_adapter.scan("example.com")
        self.assertTrue(result.ok)
        self.assertEqual(result.findings, ["api.example.com", "example.com"])
        self.assertEqual(urlopen.call_count, 3)

    def test_malformed_provider_payload_is_reported_as_an_error(self):
        response = _Response({"unexpected": "object"})
        with patch.object(crtsh_adapter.urllib.request, "urlopen", return_value=response):
            result = crtsh_adapter.scan("example.com")
        self.assertFalse(result.ok)
        self.assertIn("could not be parsed", result.error)


if __name__ == "__main__":
    unittest.main()
