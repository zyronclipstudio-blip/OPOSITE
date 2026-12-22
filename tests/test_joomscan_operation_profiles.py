"""Regression tests for JoomScan component enumeration and request timeouts."""

import unittest
from types import SimpleNamespace
from unittest.mock import patch

from parser.dictionary import parse
from engine.adapters import joomscan_adapter


class JoomscanParserTests(unittest.TestCase):
    def test_component_enumeration_and_timeout(self):
        components = parse("check example.com for joomla components")
        self.assertEqual(components.tool, "joomla_scan")
        self.assertEqual(components.extra, {"enumerate_components": True})
        self.assertEqual(components.risk, "active")

        timeout = parse("check example.com for joomla with 15 second timeout")
        self.assertEqual(timeout.tool, "joomla_scan")
        self.assertEqual(timeout.extra, {"timeout_seconds": 15})


class JoomscanAdapterTests(unittest.TestCase):
    @staticmethod
    def process():
        return SimpleNamespace(returncode=0, stdout="Joomla version 4.4\nComponent com_example detected", stderr="")

    def test_default_scan_remains_unchanged(self):
        with patch.object(joomscan_adapter, "check_binary", return_value=True), patch.object(
            joomscan_adapter, "run", return_value=self.process()
        ) as run:
            result = joomscan_adapter.scan("example.com")
        self.assertTrue(result.ok)
        self.assertEqual(run.call_args.args[0], ["joomscan", "-u", "https://example.com"])
        self.assertEqual(run.call_args.kwargs["timeout"], 90)
        self.assertTrue(any("Component" in item for item in result.findings))

    def test_component_and_timeout_options(self):
        with patch.object(joomscan_adapter, "check_binary", return_value=True), patch.object(
            joomscan_adapter, "run", return_value=self.process()
        ) as run:
            result = joomscan_adapter.scan(
                "example.com",
                options={"enumerate_components": True, "timeout_seconds": 15},
            )
        self.assertTrue(result.ok)
        self.assertEqual(
            run.call_args.args[0],
            ["joomscan", "-u", "https://example.com", "--enumerate-components", "--timeout", "15"],
        )
        self.assertEqual(run.call_args.kwargs["timeout"], 120)

    def test_invalid_options_are_rejected_before_execution(self):
        with patch.object(joomscan_adapter, "check_binary", return_value=True), patch.object(
            joomscan_adapter, "run"
        ) as run:
            invalid_timeout = joomscan_adapter.scan("example.com", options={"timeout_seconds": 300})
            invalid_flag = joomscan_adapter.scan("example.com", options={"extra_args": ["--help"]})
        self.assertFalse(invalid_timeout.ok)
        self.assertFalse(invalid_flag.ok)
        run.assert_not_called()


if __name__ == "__main__":
    unittest.main()
