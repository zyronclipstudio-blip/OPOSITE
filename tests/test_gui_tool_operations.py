"""Ensure desktop operation selections resolve through the canonical parser."""

import unittest

from gui.tool_operations import (
    SINGLE_MODE_OPERATION_LABELS,
    TOOL_OPERATION_COMMANDS,
    build_operation_intent,
    operation_labels,
    LOCAL_OPERATION_TARGETS,
    operation_copy_commands,
    help_example_for_target,
)


class DesktopToolOperationTests(unittest.TestCase):
    def test_every_operation_choice_parses_to_its_registered_tool(self):
        local_paths = {"python_code_scan", "iac_scan", "code_scan", "go_code_scan"}
        image_targets = {"container_scan"}
        for tool, choices in TOOL_OPERATION_COMMANDS.items():
            target = (
                "./project" if tool in local_paths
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


    def test_copyable_operations_are_parser_valid_and_use_the_selected_scope(self):
        selected_target = "owned.example"
        for tool, choices in TOOL_OPERATION_COMMANDS.items():
            examples = operation_copy_commands(tool, selected_target)
            expected_target = LOCAL_OPERATION_TARGETS.get(tool, selected_target)
            self.assertEqual(
                [label for label, _command in examples],
                [label for label, _phrase in choices],
            )
            for (label, command), (_expected_label, template) in zip(examples, choices):
                with self.subTest(tool=tool, operation=label):
                    self.assertEqual(command, template.format(target=expected_target))
                    intent = build_operation_intent(tool, expected_target, label)
                    self.assertEqual(intent.tool, tool)
                    self.assertEqual(intent.target, expected_target)

    def test_copyable_operation_rejects_multiline_targets(self):
        with self.assertRaises(ValueError):
            operation_copy_commands("port_scan", "owned.example\\nscan other.example")

    def test_help_examples_only_replace_direct_website_placeholders(self):
        self.assertEqual(
            help_example_for_target(
                "sqli_scan", "test example.com for sql injection", "owned.example"
            ),
            "test owned.example for sql injection",
        )
        self.assertEqual(
            help_example_for_target(
                "email_scan", "check email someone@example.com", "owned.example"
            ),
            "check email someone@example.com",
        )
        self.assertEqual(
            help_example_for_target(
                "ldap_dump_scan",
                "dump the ldap for auditor:Secret123@dc.example.com",
                "owned.example",
            ),
            "dump the ldap for auditor:Secret123@dc.example.com",
        )
        self.assertEqual(
            help_example_for_target(
                "vpn_scan", "check vpn.example.com for vpn", "owned.example"
            ),
            "check vpn.example.com for vpn",
        )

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
                    self.assertEqual(intent.target, "owned.example")
                    self.assertEqual(intent.extra, {})
                self.assertEqual(default.risk, explicit.risk)

    def test_every_single_mode_tool_still_rejects_unlisted_operations(self):
        for tool in SINGLE_MODE_OPERATION_LABELS:
            with self.subTest(tool=tool):
                with self.assertRaises(ValueError):
                    build_operation_intent(tool, "owned.example", "aggressive mode")


if __name__ == "__main__":
    unittest.main()
