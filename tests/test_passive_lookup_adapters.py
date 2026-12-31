"""Offline regression tests for passive lookup adapters.

All provider responses are mocked; these tests never contact third-party services.
"""

import io
import json
import unittest
import urllib.error
from unittest.mock import patch

from engine.adapters import crtsh_adapter, internetdb_adapter, phoneinfoga_adapter


class _Response:
    def __init__(self, body):
        self.body = body.encode("utf-8")

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        return False

    def read(self):
        return self.body


class InternetDBAdapterTests(unittest.TestCase):
    @patch("engine.adapters.internetdb_adapter.urllib.request.urlopen")
    def test_ipv4_lookup_formats_ports_cves_hostnames_and_tags(self, urlopen):
        urlopen.return_value = _Response(json.dumps({
            "ports": [22, 443],
            "vulns": ["CVE-2024-0001"],
            "hostnames": ["www.example.test"],
            "tags": ["cloud"],
        }))
        result = internetdb_adapter.scan("192.0.2.10")
        self.assertTrue(result.ok)
        self.assertEqual(result.target, "192.0.2.10")
        self.assertIn("Open ports Shodan has seen: 22, 443", result.findings)
        self.assertIn("Known CVEs already associated with this IP: CVE-2024-0001", result.findings)
        self.assertIn("Hostnames on record: www.example.test", result.findings)
        self.assertIn("Tags: cloud", result.findings)
        urlopen.assert_called_once_with("https://internetdb.shodan.io/192.0.2.10", timeout=15)

    @patch("engine.adapters.internetdb_adapter.socket.gethostbyname", return_value="192.0.2.11")
    @patch("engine.adapters.internetdb_adapter.urllib.request.urlopen")
    def test_domain_is_resolved_before_ip_lookup(self, urlopen, resolve):
        urlopen.return_value = _Response('{"ports":[443]}')
        result = internetdb_adapter.scan("example.test")
        self.assertTrue(result.ok)
        resolve.assert_called_once_with("example.test")
        self.assertEqual(urlopen.call_args.args[0], "https://internetdb.shodan.io/192.0.2.11")

    @patch("engine.adapters.internetdb_adapter.urllib.request.urlopen")
    def test_http_404_is_a_successful_empty_lookup(self, urlopen):
        urlopen.side_effect = urllib.error.HTTPError("url", 404, "not found", {}, None)
        result = internetdb_adapter.scan("192.0.2.12")
        self.assertTrue(result.ok)
        self.assertIn("no recorded data", result.findings[0])

    @patch("engine.adapters.internetdb_adapter.urllib.request.urlopen")
    def test_malformed_or_wrong_shodan_payload_fails_closed(self, urlopen):
        for payload in ("not-json", "[]", '{"ports":"443"}'):
            with self.subTest(payload=payload):
                urlopen.return_value = _Response(payload)
                result = internetdb_adapter.scan("192.0.2.13")
                self.assertFalse(result.ok)
                self.assertIn("invalid response", result.error.lower())


class CertificateTransparencyAdapterTests(unittest.TestCase):
    @patch("engine.adapters.crtsh_adapter.urllib.request.urlopen")
    def test_crtsh_names_are_normalized_deduplicated_and_sorted(self, urlopen):
        urlopen.return_value = _Response(json.dumps([
            {"name_value": "WWW.Example.test\n*.example.test"},
            {"name_value": "api.example.test\nwww.example.test"},
        ]))
        result = crtsh_adapter.scan("example.test")
        self.assertTrue(result.ok)
        self.assertEqual(result.findings, ["api.example.test", "www.example.test"])

    @patch("engine.adapters.crtsh_adapter.urllib.request.urlopen")
    def test_certspotter_fallback_is_used_after_crtsh_outage(self, urlopen):
        urlopen.side_effect = [
            OSError("crt.sh unavailable"),
            OSError("crt.sh unavailable"),
            _Response(json.dumps([{"dns_names": ["WWW.Example.test", "*.example.test"]}])),
        ]
        with patch("engine.adapters.crtsh_adapter.time.sleep"):
            result = crtsh_adapter.scan("example.test")
        self.assertTrue(result.ok)
        self.assertEqual(result.findings, ["www.example.test"])
        self.assertIn("api.certspotter.com", urlopen.call_args.args[0])

    @patch("engine.adapters.crtsh_adapter.urllib.request.urlopen", return_value=_Response("not-json"))
    def test_malformed_provider_response_is_a_failure(self, _urlopen):
        result = crtsh_adapter.scan("example.test")
        self.assertFalse(result.ok)
        self.assertIn("could not be parsed", result.error.lower())


class PhoneInfogaSafetyTests(unittest.TestCase):
    def test_phone_lookup_remains_paused_without_number_ownership_consent(self):
        result = phoneinfoga_adapter.scan("+15555550123")
        self.assertFalse(result.ok)
        self.assertIn("paused", result.error.lower())
        self.assertIn("consented", result.error.lower())


if __name__ == "__main__":
    unittest.main()
