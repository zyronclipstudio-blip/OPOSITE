"""End-to-end catalogue wiring checks for every advertised OPOSITE tool."""

import unittest
from contextlib import redirect_stdout
from io import StringIO

from engine import installer, registry
from gui.tool_operations import (
    SINGLE_MODE_OPERATION_LABELS,
    TOOL_OPERATION_COMMANDS,
    operation_labels,
)
from parser.dictionary import parse
from parser.explanations import EXPLANATIONS, format_help
from parser.topics import TOPIC_TO_TOOL, resolve_topic
from cli import handle_input
from pathlib import Path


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
                aliases = [
                    topic for topic, mapped_tool in TOPIC_TO_TOOL.items()
                    if mapped_tool == tool
                ]
                self.assertTrue(aliases, f"{tool} has no help-topic alias")
                self.assertEqual(resolve_topic(aliases[0]), tool)
                output = StringIO()
                with redirect_stdout(output):
                    handle_input(f"help {aliases[0]}")
                self.assertIn(explanation.plain_summary, output.getvalue())
                if intent.target is not None:
                    self.assertTrue(intent.target.strip())

    def test_desktop_help_dialog_renders_each_tools_example_command(self):
        source = (
            Path(__file__).resolve().parents[1] / "gui" / "tools_panel.py"
        ).read_text(encoding="utf-8")
        self.assertIn('text=explanation.example_phrase', source)
        self.assertIn('text="Example command"', source)

    def test_every_registered_tool_has_a_desktop_operation(self):
        configured = set(TOOL_OPERATION_COMMANDS) | set(SINGLE_MODE_OPERATION_LABELS)
        self.assertEqual(configured, set(registry._REGISTRY))
        for tool in registry._REGISTRY:
            with self.subTest(tool=tool):
                self.assertTrue(operation_labels(tool))

    def test_every_pro_executable_has_an_install_or_prerequisite_path(self):
        supported_paths = (
            set(installer._INSTALL_COMMANDS)
            | set(installer._MANUAL_DOWNLOAD_URLS)
            | set(installer._GIT_SCRIPT_TOOLS)
            | set(installer._DOCKER_IMAGE_TOOLS)
            | set(installer._UNSUPPORTED_RUNTIME_TOOLS)
        )
        for tool in registry._REGISTRY:
            if registry.tier_for(tool) != "pro":
                continue
            binary = registry.binary_for(tool)
            with self.subTest(tool=tool, binary=binary):
                self.assertIsNotNone(binary)
                self.assertIn(
                    binary,
                    supported_paths,
                    f"{tool} has no install path or explicit prerequisite",
                )

    def test_pro_catalogue_has_exactly_fifty_fully_documented_tools(self):
        pro_tools = {
            tool for tool in registry._REGISTRY
            if registry.tier_for(tool) == "pro"
        }
        self.assertEqual(len(pro_tools), 50)
        for tool in pro_tools:
            with self.subTest(tool=tool):
                self.assertTrue(EXPLANATIONS[tool].name.strip())


if __name__ == "__main__":
    unittest.main()
