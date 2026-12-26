"""Ensure desktop operation selections resolve through the canonical parser."""

import unittest

from gui.tool_operations import (
    SINGLE_MODE_OPERATION_LABELS,
    TOOL_OPERATION_COMMANDS,
    build_operation_intent,
    operation_labels,
)


class DesktopToolOperationTests(unittest.TestCase):
    def test_every_operation_choice_parses_to_its_registered_tool(self):
        local_paths = {"python_code_scan", "iac_scan", "code_scan", "go_code_scan", "phone_scan"}
        image_targets = {"container_scan"}
        for tool, choices in TOOL_OPERATION_COMMANDS.items():
            target = (
                "auto" if tool == "phone_scan"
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

    def test_local_workspace_tool_operations_accept_windows_paths_with_spaces(self):
        windows_path = r"C:\\Users\\Developer\\My Projects\\OPOSITE"
        intent = build_operation_intent("python_code_scan", windows_path, "High severity only")
        self.assertEqual(intent.tool, "python_code_scan")
        self.assertEqual(intent.target, windows_path)
        self.assertEqual(intent.extra.get("severity"), "high")

    def test_advanced_local_tools_accept_result_limit_controls(self):
        intent = build_operation_intent("sbom_scan", r"C:\\Users\\Dev\\Project A", "Limit findings to 25")
        self.assertEqual(intent.tool, "sbom_scan")
        self.assertEqual(intent.extra, {"max_findings": 25})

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
