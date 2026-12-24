"""Safe unit tests for the passive and deliberately paused registry entries.

These tests mock provider responses. They never contact public targets or
execute credential checks.
"""
import io
import json
import unittest
from unittest.mock import patch

from engine import registry
from engine.adapters import changeme_adapter, crtsh_adapter, internetdb_adapter, phoneinfoga_adapter


class PassiveAdapterTests(unittest.TestCase):
    def test_internetdb_parses_mocked_passive_lookup(self):
        payload = {
            "ports": [80, 443],
            "vulns": ["CVE-2025-1234"],
            "hostnames": ["owned-lab.example"],
            "tags": ["cloud"],
        }
        response = io.BytesIO(json.dumps(payload).encode("utf-8"))
        with patch.object(internetdb_adapter.urllib.request, "urlopen", return_value=response):
            result = internetdb_adapter.scan("203.0.113.10")

        self.assertTrue(result.ok)
        self.assertTrue(any("80, 443" in item for item in result.findings))
        self.assertTrue(any("CVE-2025-1234" in item for item in result.findings))
        self.assertTrue(any("owned-lab.example" in item for item in result.findings))

    def test_internetdb_handles_no_record_without_network(self):
        error = internetdb_adapter.urllib.error.HTTPError(
            "https://internetdb.shodan.io/203.0.113.10", 404, "not found", {}, None
        )
        with patch.object(internetdb_adapter.urllib.request, "urlopen", side_effect=error):
            result = internetdb_adapter.scan("203.0.113.10")

        self.assertTrue(result.ok)
        self.assertTrue(any("no recorded data" in item.lower() for item in result.findings))

    def test_certificate_transparency_parser_uses_mocked_provider_data(self):
        payload = [
            {"name_value": "www.owned-lab.example\napi.owned-lab.example"},
            {"name_value": "*.owned-lab.example\nwww.owned-lab.example"},
        ]
        response = io.BytesIO(json.dumps(payload).encode("utf-8"))
        with patch.object(crtsh_adapter.urllib.request, "urlopen", return_value=response):
            result = crtsh_adapter.scan("owned-lab.example")

        self.assertTrue(result.ok)
        self.assertEqual(
            result.findings,
            ["api.owned-lab.example", "www.owned-lab.example"],
        )

    def test_phoneinfoga_is_paused_without_external_lookup(self):
        result = phoneinfoga_adapter.scan("+15555550123")
        self.assertFalse(result.ok)
        self.assertIn("paused", result.error.lower())
        self.assertIn("consented", result.error.lower())


class DeliberatelyPausedRegistryTests(unittest.TestCase):
    def test_default_credentials_tool_is_not_executed_when_deferred(self):
        with patch.object(changeme_adapter, "check_binary", return_value=False), patch.object(
            changeme_adapter, "run"
        ) as run:
            result = registry.run("default_creds_scan", "198.51.100.10")

        self.assertFalse(result.ok)
        self.assertIn("deferred", result.error.lower())
        run.assert_not_called()

    def test_metadata_harvesting_is_paused_even_if_a_binary_is_present(self):
        from engine.adapters import metagoofil_adapter

        with patch.object(metagoofil_adapter, "scan") as scan:
            result = registry.run("metadata_scan", "owned-lab.example")

        self.assertFalse(result.ok)
        self.assertIn("paused", result.error.lower())
        self.assertIn("archived", result.error.lower())
        scan.assert_not_called()

    def test_registry_paused_tools_are_explicit(self):
        self.assertEqual(
            registry._PAUSED_TOOLS,
            {"phone_scan", "default_creds_scan", "metadata_scan"},
        )
        self.assertTrue(registry.is_paused("phone_scan"))
        self.assertTrue(registry.is_paused("default_creds_scan"))
        self.assertTrue(registry.is_paused("metadata_scan"))


if __name__ == "__main__":
    unittest.main()
