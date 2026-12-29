"""Target-aware copyable examples for OPOSITE's desktop help dialogs."""

import unittest

from gui.tool_operations import (
    LOCAL_OPERATION_TARGETS,
    operation_copy_commands,
    help_example_for_target,
    selected_help_target,
)


class TargetAwareHelpTests(unittest.TestCase):
    def test_website_operation_examples_use_selected_authorized_target(self):
        examples = operation_copy_commands("port_scan", "owned.example")
        self.assertTrue(examples)
        self.assertTrue(all("owned.example" in command for _, command in examples))

    def test_local_operations_keep_local_targets(self):
        for tool, expected in LOCAL_OPERATION_TARGETS.items():
            with self.subTest(tool=tool):
                examples = operation_copy_commands(tool, "owned.example")
                self.assertTrue(examples)
                self.assertTrue(all(expected in command for _, command in examples))

    def test_help_replaces_only_plain_website_placeholder(self):
        self.assertEqual(
            help_example_for_target("sqli_scan", "test example.com for SQL injection", "owned.example"),
            "test owned.example for SQL injection",
        )
        self.assertEqual(
            help_example_for_target("email_scan", "check someone@example.com", "owned.example"),
            "check someone@example.com",
        )

    def test_current_target_wins_only_while_still_authorized(self):
        targets = ["first.example", "second.example"]
        self.assertEqual(selected_help_target(targets, "first.example"), "first.example")
        self.assertEqual(selected_help_target(targets, "removed.example"), "second.example")
        self.assertEqual(selected_help_target([], "removed.example"), None)

    def test_copy_examples_reject_empty_and_multiline_targets(self):
        with self.assertRaises(ValueError):
            operation_copy_commands("port_scan", "")
        with self.assertRaises(ValueError):
            operation_copy_commands("port_scan", "owned.example\\nscan other.example")


if __name__ == "__main__":
    unittest.main()
