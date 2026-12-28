"""End-to-end catalogue wiring checks for every advertised OPOSITE tool."""

import unittest

from engine import registry
from gui.tool_operations import (
    SINGLE_MODE_OPERATION_LABELS,
    TOOL_OPERATION_COMMANDS,
    operation_labels,
)
from parser.dictionary import parse
from parser.explanations import EXPLANATIONS, format_help


class ToolWiringCompletenessTests(unittest.TestCase):
    def test_every_registered_tool_has_complete_help_and_a_working_example(self):
        self.assertEqual(set(EXPLANATIONS), set(registry._REGISTRY))
        for tool, explanation in EXPLANATIONS.items():
            with self.subTest(tool=tool):
                for field in (
                    "name",
                    "plain_summary",
                    "why_it_matters",
                    "example_phrase",
                    "good_to_know",
                ):
                    self.assertTrue(
                        getattr(explanation, field).strip(),
                        f"{tool} is missing help field: {field}",
                    )

                rendered = format_help(tool)
                self.assertIn(explanation.plain_summary, rendered)
                self.assertIn(explanation.why_it_matters, rendered)
                self.assertIn(explanation.example_phrase, rendered)
                self.assertIn(explanation.good_to_know, rendered)

                intent = parse(explanation.example_phrase)
                self.assertIsNotNone(
                    intent,
                    f"{tool} help example does not parse: {explanation.example_phrase}",
                )
                self.assertEqual(intent.tool, tool)
                if intent.target is not None:
                    self.assertTrue(intent.target.strip())

    def test_every_registered_tool_has_a_desktop_operation(self):
        configured = set(TOOL_OPERATION_COMMANDS) | set(SINGLE_MODE_OPERATION_LABELS)
        self.assertEqual(configured, set(registry._REGISTRY))
        for tool in registry._REGISTRY:
            with self.subTest(tool=tool):
                self.assertTrue(operation_labels(tool))

    def test_pro_catalogue_has_exactly_fifty_fully_documented_tools(self):
        pro_tools = {
            tool for tool in registry._REGISTRY
            if registry.tier_for(tool) == "pro"
        }
        self.assertEqual(len(pro_tools), 50)
        self.assertEqual(
            pro_tools,
            {tool for tool in EXPLANATIONS if registry.tier_for(tool) == "pro"},
        )
        for tool in pro_tools:
            with self.subTest(tool=tool):
                self.assertIn("- Pro", EXPLANATIONS[tool].name)


if __name__ == "__main__":
    unittest.main()
