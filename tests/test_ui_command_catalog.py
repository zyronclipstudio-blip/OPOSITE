"""Verify the download portal catalogue and desktop tool commands."""

from __future__ import annotations

import re
import unittest
from pathlib import Path

from engine import registry
from gui.tool_operations import SINGLE_MODE_OPERATION_LABELS, TOOL_OPERATION_COMMANDS
from parser.dictionary import parse


ROOT = Path(__file__).resolve().parents[1]
HOME_SOURCE = (ROOT / "site" / "pages" / "index.js").read_text(encoding="utf-8")
APP_SOURCE = (ROOT / "site" / "pages" / "app.js").read_text(encoding="utf-8")


def _object_block(source: str, name: str) -> str:
    match = re.search(
        rf"const {re.escape(name)} = \{{(.*?)^\}};",
        source,
        flags=re.MULTILINE | re.DOTALL,
    )
    if not match:
        raise AssertionError(f"Could not find {name} object in the source.")
    return match.group(1)


def _catalog(source: str) -> dict[str, set[str]]:
    block = _object_block(source, "CATALOG")
    result: dict[str, set[str]] = {}
    for tier, values in re.findall(
        r"^\s*(standard|pro|pro_max):\s*\[(.*?)\],?\s*$",
        block,
        flags=re.MULTILINE | re.DOTALL,
    ):
        result[tier] = set(re.findall(r'"([^"]+)"', values))
    return result


class UiCommandCatalogTests(unittest.TestCase):
    def test_download_portal_advertises_the_known_tool_catalog_once(self):
        catalog = _catalog(HOME_SOURCE)
        self.assertEqual(set(catalog), {"standard", "pro", "pro_max"})
        names = [name for tier in ("standard", "pro", "pro_max") for name in catalog[tier]]
        self.assertEqual(len(names), 106)
        self.assertEqual(len(names), len(set(names)))
        self.assertNotIn("Launch OPOSITE", HOME_SOURCE)

    def test_website_does_not_expose_a_browser_execution_surface(self):
        self.assertIn("download", HOME_SOURCE.lower())
        self.assertIn("BrowserWorkspaceUnavailable", APP_SOURCE)
        self.assertIn("browser terminal is no longer available", APP_SOURCE.lower())
        for retired_runtime_marker in ("fetch(", "runIntent(", "API_BASE", "TOOL_HELP", "TOOL_OPERATIONS"):
            with self.subTest(marker=retired_runtime_marker):
                self.assertNotIn(retired_runtime_marker, APP_SOURCE)

    def test_desktop_tool_operation_examples_parse_to_their_registered_adapters(self):
        self.assertTrue(TOOL_OPERATION_COMMANDS)
        for tool, operations in TOOL_OPERATION_COMMANDS.items():
            self.assertTrue(registry.is_registered(tool), tool)
            self.assertTrue(operations, tool)
            for label, phrase_template in operations:
                phrase = phrase_template.format(target="owned.example")
                with self.subTest(tool=tool, label=label, phrase=phrase):
                    intent = parse(phrase)
                    self.assertIsNotNone(intent, phrase)
                    self.assertEqual(intent.tool, tool)
                    self.assertEqual(intent.target, "owned.example")

    def test_desktop_single_mode_catalog_entries_are_registered(self):
        self.assertTrue(SINGLE_MODE_OPERATION_LABELS)
        for tool, label in SINGLE_MODE_OPERATION_LABELS.items():
            with self.subTest(tool=tool):
                self.assertTrue(label.strip())
                self.assertTrue(registry.is_registered(tool), tool)


if __name__ == "__main__":
    unittest.main()
