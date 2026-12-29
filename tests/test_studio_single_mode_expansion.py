"""Studio operation coverage for the 67 adapters without custom option profiles."""

import unittest

from engine import registry
from parser.dictionary import risk_for
from gui.tool_operations import (
    SINGLE_MODE_OPERATION_LABELS,
    build_operation_intent,
    operation_labels,
    LOCAL_NO_TARGET_TOOLS,
)


class StudioSingleModeExpansionTests(unittest.TestCase):
    def test_every_non_option_tool_has_one_explicit_studio_operation(self):
        expected = set(registry._REGISTRY) - set(registry._OPTION_CAPABLE_TOOLS)
        self.assertEqual(set(SINGLE_MODE_OPERATION_LABELS), expected)

    def test_every_operation_maps_to_the_selected_registered_adapter(self):
        for tool, label in SINGLE_MODE_OPERATION_LABELS.items():
            with self.subTest(tool=tool):
                self.assertIn(label, operation_labels(tool))
                target = None if tool in LOCAL_NO_TARGET_TOOLS else ("wss://owned.example/ws" if tool == "websocket_scan" else ("com.example.owned" if tool == "android_runtime_enum_scan" else "owned.example"))
                intent = build_operation_intent(tool, target, label)
                self.assertEqual(intent.tool, tool)
                self.assertEqual(intent.target, target)
                self.assertEqual(intent.risk, risk_for(tool))
                self.assertEqual(intent.extra, {})
                self.assertTrue(registry.is_registered(intent.tool))

    def test_single_mode_tools_reject_unlisted_operation_names(self):
        for tool in SINGLE_MODE_OPERATION_LABELS:
            with self.subTest(tool=tool):
                with self.assertRaises(ValueError):
                    build_operation_intent(tool, "owned.example", "invented aggressive mode")


if __name__ == "__main__":
    unittest.main()
