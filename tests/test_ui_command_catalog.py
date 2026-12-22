"""Verify every visible OPOSITE command maps to its intended registered adapter."""

from __future__ import annotations

import re
import unittest
from pathlib import Path

from engine import registry
from parser.dictionary import _PATTERNS, parse
from gui.tool_operations import SINGLE_MODE_OPERATION_LABELS


ROOT = Path(__file__).resolve().parents[1]
APP_SOURCE = (ROOT / "site" / "pages" / "app.js").read_text(encoding="utf-8")
HOME_SOURCE = (ROOT / "site" / "pages" / "index.js").read_text(encoding="utf-8")


def _object_block(source: str, name: str) -> str:
    match = re.search(
        rf"const {re.escape(name)} = \{{(.*?)^\}};",
        source,
        flags=re.MULTILINE | re.DOTALL,
    )
    if not match:
        raise AssertionError(f"Could not find {name} object in the website source.")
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


def _help_examples() -> dict[str, tuple[str, str]]:
    block = _object_block(APP_SOURCE, "TOOL_HELP")
    return {
        name: (example, risk)
        for name, example, risk in re.findall(
            r'^\s*"([^"]+)": \{ example: "([^"]+)", description: "[^"]*", risk: "(passive|active|intrusive)" \},?$',
            block,
            flags=re.MULTILINE,
        )
    }


def _command_groups() -> dict[str, list[str]]:
    block = _object_block(APP_SOURCE, "TOOL_COMMANDS")
    groups: dict[str, list[str]] = {}
    for name, values in re.findall(
        r'^\s*"([^"]+)":\s*\[(.*?)^\s*\],?\s*$',
        block,
        flags=re.MULTILINE | re.DOTALL,
    ):
        groups[name] = re.findall(r'"([^"]+)"', values)
    return groups


class UiCommandCatalogTests(unittest.TestCase):
    def test_homepage_and_app_advertise_the_same_catalog(self):
        app_catalog = _catalog(APP_SOURCE)
        self.assertEqual(app_catalog, _catalog(HOME_SOURCE))
        self.assertEqual(sum(map(len, app_catalog.values())), 106)

    def test_every_advertised_tool_has_help_and_a_registered_adapter(self):
        catalog = set().union(*_catalog(APP_SOURCE).values())
        examples = _help_examples()
        self.assertEqual(catalog, set(examples))
        self.assertEqual(catalog, set(_command_groups()))

        for name, (phrase, risk) in examples.items():
            with self.subTest(tool=name, phrase=phrase):
                intent = parse(phrase)
                self.assertIsNotNone(intent, f"Help example does not parse: {phrase}")
                self.assertTrue(registry.is_registered(intent.tool), name)
                self.assertEqual(intent.risk, risk)

    def test_browser_help_exposes_the_new_typed_operation_profiles(self):
        block = _object_block(APP_SOURCE, "TOOL_OPERATIONS")
        expected = {
            "SSH Configuration Check (ssh-audit)",
            "Subdomain Permutation Discovery (altdns)",
            "Website Screenshotting (gowitness)",
            "Multi-Cloud Storage Discovery (CloudBrute)",
            "WAF Detection (wafw00f)",
            "Typosquatting Domain Detection (dnstwist)",
            "Vulnerable JS Library Detection (retire.js)",
            "Public Info Gathering (theHarvester)",
            "Dependency Vulnerability Scan (OSV-Scanner)",
            "Document Metadata Harvesting (metagoofil)",
            "Rails Code Security Scan (Brakeman)",
        }
        for tool in expected:
            with self.subTest(tool=tool):
                self.assertIn(f'"{tool}":', block)

    def test_browser_operation_examples_parse_to_their_real_adapters(self):
        block = _object_block(APP_SOURCE, "TOOL_OPERATIONS")
        expected_tools = {
            "SSH Configuration Check (ssh-audit)": "ssh_audit_scan",
            "Subdomain Permutation Discovery (altdns)": "subdomain_permutation_scan",
            "Website Screenshotting (gowitness)": "screenshot_scan",
            "Multi-Cloud Storage Discovery (CloudBrute)": "cloud_bucket_scan",
            "WAF Detection (wafw00f)": "waf_scan",
            "Typosquatting Domain Detection (dnstwist)": "typosquat_scan",
            "Vulnerable JS Library Detection (retire.js)": "jslib_scan",
            "Public Info Gathering (theHarvester)": "osint_scan",
            "Dependency Vulnerability Scan (OSV-Scanner)": "dependency_scan",
            "Document Metadata Harvesting (metagoofil)": "metadata_scan",
            "Rails Code Security Scan (Brakeman)": "ruby_code_scan",
        }
        for label, tool in expected_tools.items():
            match = re.search(
                rf'"{re.escape(label)}": \\[(.*?)^  \\],',
                block,
                flags=re.MULTILINE | re.DOTALL,
            )
            self.assertIsNotNone(match, label)
            commands = re.findall(r'command: "([^"]+)"', match.group(1))
            self.assertTrue(commands, f"{label} has no command examples")
            for command in commands:
                with self.subTest(label=label, command=command):
                    intent = parse(command)
                    self.assertIsNotNone(intent, f"Browser operation command does not parse: {command}")
                    self.assertEqual(intent.tool, tool)
                    self.assertTrue(registry.is_registered(intent.tool))

    def test_conversational_wrappers_work_for_every_tool_help_command(self):
        examples = _help_examples()
        for name, (phrase, _risk) in examples.items():
            expected = parse(phrase)
            self.assertIsNotNone(expected, name)
            wrapped_phrases = (
                f"Can you please {phrase} for me?",
                f"I need you to {phrase} now",
                f"Please {phrase}",
            )
            for wrapped in wrapped_phrases:
                with self.subTest(tool=name, phrase=wrapped):
                    intent = parse(wrapped)
                    self.assertIsNotNone(intent, f"Command does not parse: {wrapped}")
                    self.assertEqual(intent.tool, expected.tool)
                    self.assertEqual(intent.target, expected.target)
                    self.assertEqual(intent.extra, expected.extra)
                    self.assertEqual(intent.risk, expected.risk)


    def test_all_67_single_mode_tools_have_at_least_eight_distinct_commands(self):
        examples = _help_examples()
        groups = _command_groups()
        for tool in SINGLE_MODE_OPERATION_LABELS:
            matches = [
                (name, phrases)
                for name, phrases in groups.items()
                if parse(examples[name][0]).tool == tool
            ]
            with self.subTest(tool=tool):
                self.assertEqual(len(matches), 1, f"Expected one command group for {tool}")
                name, phrases = matches[0]
                self.assertGreaterEqual(len(phrases), 8, f"{name} needs more English command variants")
                self.assertEqual(len(phrases), len(set(phrases)), f"{name} has duplicate commands")

    def test_every_command_phrase_routes_only_to_its_intended_adapter(self):
        examples = _help_examples()
        groups = _command_groups()
        self.assertEqual(len(groups), 106)
        self.assertEqual(sum(len(phrases) for phrases in groups.values()), 1545)
        for name, phrases in groups.items():
            self.assertEqual(len(phrases), len(set(phrases)), f"Duplicate commands for {name}")
            example_intent = parse(examples[name][0])
            self.assertIsNotNone(example_intent, name)
            expected_tool = example_intent.tool

            for phrase in phrases:
                normalized = phrase.strip().lower().rstrip(".")
                with self.subTest(tool=name, phrase=phrase):
                    intent = parse(phrase)
                    self.assertIsNotNone(intent, f"Command does not parse: {phrase}")
                    self.assertEqual(intent.tool, expected_tool)
                    self.assertTrue(registry.is_registered(intent.tool))
                    if "<target>" in phrase:
                        target_intent = parse(phrase.replace("<target>", "owned.example"))
                        self.assertIsNotNone(target_intent, f"Target variant does not parse: {phrase}")
                        self.assertEqual(target_intent.tool, expected_tool)
                        self.assertEqual(target_intent.target, "owned.example")

                    explicit_matches = {
                        tool
                        for pattern, tool, _description, _risk in _PATTERNS
                        if re.match(pattern, normalized)
                    }
                    self.assertEqual(
                        explicit_matches,
                        {expected_tool},
                        f"Command matches multiple tools or no explicit tool: {phrase}",
                    )


if __name__ == "__main__":
    unittest.main()
