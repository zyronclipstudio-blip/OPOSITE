"""Ensure desktop operation selections resolve through the canonical parser."""

import unittest

from gui.tool_operations import (
    SINGLE_MODE_OPERATION_LABELS,
    TOOL_OPERATION_COMMANDS,
    build_operation_intent,
    operation_labels,
    LOCAL_NO_TARGET_TOOLS,
)


class DesktopToolOperationTests(unittest.TestCase):
    def test_every_operation_choice_parses_to_its_registered_tool(self):
        local_paths = {"python_code_scan", "iac_scan", "code_scan", "go_code_scan"}
        image_targets = {"container_scan"}
        for tool, choices in TOOL_OPERATION_COMMANDS.items():
            target = (
                "wss://owned.example/ws" if tool == "websocket_scan"
                else "./project" if tool in local_paths
                else "nginx:latest" if tool in image_targets
                else "example.com"
            )
            labels = operation_labels(tool)
            self.assertEqual(labels[:len(choices)], tuple(label for label, _phrase in choices))
            self.assertEqual(labels[len(choices):], ("Limit findings to 10", "Limit findings to 25", "Limit findings to 50", "Limit findings to 100"))
            for label, _phrase in choices:
                with self.subTest(tool=tool, operation=label):
                    intent = build_operation_intent(tool, target, label)
                    self.assertEqual(intent.tool, tool)
                    self.assertEqual(intent.target, target)
                    self.assertIsInstance(intent.extra, dict)

    def test_unknown_operation_is_rejected_before_execution(self):
        with self.assertRaises(ValueError):
            build_operation_intent("port_scan", "example.com", "arbitrary raw option")

    def test_every_single_mode_tool_keeps_the_simple_default_run_path(self):
        for tool, label in SINGLE_MODE_OPERATION_LABELS.items():
            with self.subTest(tool=tool):
                default = build_operation_intent(tool, "owned.example", "")
                explicit = build_operation_intent(tool, "owned.example", label)
                for intent in (default, explicit):
                    self.assertEqual(intent.tool, tool)
                    self.assertEqual(intent.target, None if tool in LOCAL_NO_TARGET_TOOLS else "owned.example")
                    self.assertEqual(intent.extra, {})
                self.assertEqual(default.risk, explicit.risk)

    def test_every_single_mode_tool_still_rejects_unlisted_operations(self):
        for tool in SINGLE_MODE_OPERATION_LABELS:
            with self.subTest(tool=tool):
                with self.assertRaises(ValueError):
                    build_operation_intent(tool, "owned.example", "aggressive mode")


if __name__ == "__main__":
    unittest.main()
