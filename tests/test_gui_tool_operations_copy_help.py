"""Tests for copy-ready help examples and target substitution."""

import unittest

from gui.tool_operations import (
    LOCAL_NO_TARGET_TOOLS,
    LOCAL_OPERATION_TARGETS,
    TOOL_OPERATION_COMMANDS,
    build_operation_intent,
    help_example_for_target,
    operation_copy_commands,
)


class CopyableHelpCommandTests(unittest.TestCase):
    def test_operation_examples_use_the_selected_authorized_target(self):
        selected = "owned.example"
        for tool, choices in TOOL_OPERATION_COMMANDS.items():
            if tool in LOCAL_NO_TARGET_TOOLS:
                continue
            examples = operation_copy_commands(tool, selected)
            expected_target = LOCAL_OPERATION_TARGETS.get(tool, selected)
            self.assertEqual(
                [label for label, _ in examples],
                [label for label, _ in choices],
            )
            for (label, command), (_expected_label, template) in zip(examples, choices):
                with self.subTest(tool=tool, operation=label):
                    self.assertEqual(command, template.format(target=expected_target))
                    intent = build_operation_intent(tool, expected_target, label)
                    self.assertEqual(intent.tool, tool)
                    self.assertEqual(intent.target, expected_target)

    def test_multiline_target_is_rejected(self):
        with self.assertRaises(ValueError):
            operation_copy_commands("port_scan", "owned.example\nscan other.example")

    def test_only_plain_website_placeholders_are_replaced(self):
        self.assertEqual(
            help_example_for_target("sqli_scan", "test example.com for SQL injection", "owned.example"),
            "test owned.example for SQL injection",
        )
        self.assertEqual(
            help_example_for_target("email_scan", "check email someone@example.com", "owned.example"),
            "check email someone@example.com",
        )
        self.assertEqual(
            help_example_for_target("vpn_scan", "check vpn.example.com for VPN", "owned.example"),
            "check vpn.example.com for VPN",
        )

    def test_no_authorized_target_does_not_invent_a_default(self):
        with self.assertRaises(ValueError):
            operation_copy_commands("port_scan", None)


if __name__ == "__main__":
    unittest.main()
