"""Regression tests for WPScan's bounded plugin, theme and backup enumeration."""

import json
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from parser.dictionary import parse
from engine.adapters import wpscan_adapter


class WpscanParserTests(unittest.TestCase):
    def test_plugin_and_theme_enumeration(self):
        cases = (
            ("check example.com for vulnerable wordpress plugins", {"enumerate": ["vp"]}),
            ("check example.com for all wordpress plugins using passive detection", {"enumerate": ["ap"], "plugins_detection": "passive"}),
            ("check example.com for all wordpress plugins using mixed detection", {"enumerate": ["ap"], "plugins_detection": "mixed"}),
            ("check example.com for vulnerable wordpress themes", {"enumerate": ["vt"]}),
            ("check example.com for all wordpress themes", {"enumerate": ["at"]}),
        )
        for phrase, expected in cases:
            with self.subTest(phrase=phrase):
                intent = parse(phrase)
                self.assertEqual(intent.tool, "wordpress_scan")
                self.assertEqual(intent.extra, expected)
                self.assertEqual(intent.risk, "active")

    def test_backup_enumeration_modes(self):
        cases = (
            ("find example.com for wordpress config backups", "cb"),
            ("find example.com for wordpress database exports", "dbe"),
            ("find example.com for wordpress backup folders", "bf"),
        )
        for phrase, code in cases:
            with self.subTest(phrase=phrase):
                intent = parse(phrase)
                self.assertEqual(intent.tool, "wordpress_scan")
                self.assertEqual(intent.extra, {"enumerate": [code]})


class WpscanAdapterTests(unittest.TestCase):
    @staticmethod
    def process():
        payload = {
            "version": {"number": "6.7"},
            "plugins": {"sample-plugin": {"vulnerabilities": [{"title": "Example issue"}]}},
            "main_theme": {"slug": "sample-theme"},
            "themes": {"sample-theme": {"vulnerabilities": []}},
            "config_backups": ["wp-config.php.bak"],
            "db_exports": ["database.sql"],
            "backup_dirs": ["/backup/"],
        }
        return SimpleNamespace(returncode=0, stdout=json.dumps(payload), stderr="")

    def test_default_scan_preserves_existing_profile(self):
        with patch.object(wpscan_adapter, "check_binary", return_value=True), patch.object(
            wpscan_adapter, "run", return_value=self.process()
        ) as run:
            result = wpscan_adapter.scan("example.com")
        self.assertTrue(result.ok)
        self.assertEqual(
            run.call_args.args[0],
            ["wpscan", "--url", "https://example.com", "--no-banner", "--format", "json", "--no-update", "--random-user-agent"],
        )
        self.assertEqual(run.call_args.kwargs["timeout"], 120)
        self.assertTrue(any("WordPress version" in item for item in result.findings))
        self.assertTrue(any("Theme found" in item for item in result.findings))
        self.assertTrue(any("Configuration backup found" in item for item in result.findings))

    def test_plugin_theme_and_backup_modes_use_allowlisted_enumeration(self):
        with patch.object(wpscan_adapter, "check_binary", return_value=True), patch.object(
            wpscan_adapter, "run", return_value=self.process()
        ) as run:
            result = wpscan_adapter.scan(
                "example.com",
                options={"enumerate": ["vp", "vt", "cb"], "plugins_detection": "passive"},
            )
        self.assertTrue(result.ok)
        command = run.call_args.args[0]
        self.assertEqual(command[command.index("--enumerate") + 1], "vp,vt,cb")
        self.assertEqual(command[command.index("--plugins-detection") + 1], "passive")
        self.assertEqual(run.call_args.kwargs["timeout"], 180)

    def test_aggressive_user_enumeration_and_arbitrary_values_are_not_exposed(self):
        with patch.object(wpscan_adapter, "check_binary", return_value=True), patch.object(
            wpscan_adapter, "run"
        ) as run:
            invalid_enum = wpscan_adapter.scan("example.com", options={"enumerate": ["u"]})
            aggressive = wpscan_adapter.scan(
                "example.com",
                options={"enumerate": ["ap"], "plugins_detection": "aggressive"},
            )
            invalid_flag = wpscan_adapter.scan("example.com", options={"extra_args": ["--help"]})
        self.assertFalse(invalid_enum.ok)
        self.assertFalse(aggressive.ok)
        self.assertFalse(invalid_flag.ok)
        run.assert_not_called()


if __name__ == "__main__":
    unittest.main()
