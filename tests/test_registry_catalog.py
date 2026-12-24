"""Catalog integrity checks: every advertised tool must resolve to a real adapter and binary."""

import unittest

from engine import registry
from parser.dictionary import parse
from parser.explanations import EXPLANATIONS, format_help


class RegistryCatalogTests(unittest.TestCase):
    def test_every_registered_tool_has_a_binary(self):
        self.assertEqual(set(registry._REGISTRY), set(registry._BINARY_NAMES))
        self.assertEqual(len(registry._REGISTRY), 106)

    def test_every_registered_tool_has_a_callable_adapter(self):
        for name, handler in registry._REGISTRY.items():
            with self.subTest(tool=name):
                self.assertTrue(callable(handler), f"{name} has no callable adapter")

    def test_binary_backed_and_pure_python_tools_are_explicit(self):
        pure_python = {"exposure_scan", "cert_transparency_scan", "phone_scan"}
        actual_pure_python = {
            name for name, binary in registry._BINARY_NAMES.items()
            if binary is None
        }
        self.assertEqual(actual_pure_python, pure_python)

        for name, binary in registry._BINARY_NAMES.items():
            with self.subTest(tool=name):
                if binary is not None:
                    self.assertIsInstance(binary, str)
                    self.assertTrue(binary.strip())
                    self.assertNotIn(binary, {"standard", "pro", "pro_max"})


    def test_every_registered_tool_has_complete_plain_english_help(self):
        self.assertEqual(set(registry._REGISTRY), set(EXPLANATIONS))
        for tool, explanation in EXPLANATIONS.items():
            with self.subTest(tool=tool):
                for field in ("name", "plain_summary", "why_it_matters", "example_phrase"):
                    self.assertTrue(
                        str(getattr(explanation, field, "")).strip(),
                        f"{tool} is missing help field: {field}",
                    )
                rendered = format_help(tool)
                self.assertIn(explanation.name, rendered)
                self.assertIn(explanation.plain_summary, rendered)
                self.assertIn(explanation.why_it_matters, rendered)
                self.assertIn(explanation.example_phrase, rendered)

    def test_every_help_example_resolves_to_its_own_tool(self):
        for tool, explanation in EXPLANATIONS.items():
            with self.subTest(tool=tool, example=explanation.example_phrase):
                intent = parse(explanation.example_phrase)
                self.assertIsNotNone(
                    intent, f"{tool}'s example is not recognized by the command parser"
                )
                self.assertEqual(
                    intent.tool, tool,
                    f"{tool}'s help example resolves to {intent.tool}",
                )

    def test_all_explicit_tiers_are_supported(self):
        for name, tier in registry._TIERS.items():
            with self.subTest(tool=name):
                self.assertIn(name, registry._REGISTRY)
                self.assertIn(tier, {"standard", "pro", "pro_max"})


if __name__ == "__main__":
    unittest.main()
