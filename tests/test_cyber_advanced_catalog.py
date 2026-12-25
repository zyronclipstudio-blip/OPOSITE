"""Integrity checks for the Cyber Advanced catalogue."""
import unittest
from engine import registry
from engine.adapters.advanced_local import ADVANCED_TOOL_CONFIGS, COMMANDS

class CyberAdvancedCatalogTests(unittest.TestCase):
    def test_exactly_44_new_tools_are_registered(self):
        self.assertEqual(len(ADVANCED_TOOL_CONFIGS), 44)
        self.assertEqual(len(set(ADVANCED_TOOL_CONFIGS)), 44)
        self.assertTrue(set(ADVANCED_TOOL_CONFIGS).issubset(registry._REGISTRY))

    def test_every_tool_has_command_binary_and_pro_max_tier(self):
        self.assertEqual(set(ADVANCED_TOOL_CONFIGS.values()), set(COMMANDS))
        for key, binary in ADVANCED_TOOL_CONFIGS.items():
            with self.subTest(tool=key):
                self.assertTrue(callable(registry._REGISTRY[key]))
                self.assertEqual(registry.binary_for(key), binary)
                self.assertEqual(registry.tier_for(key), "pro_max")

    def test_all_advanced_binaries_are_local_only(self):
        from engine.adapters.base import LOCAL_ONLY_BINARIES
        self.assertTrue(set(ADVANCED_TOOL_CONFIGS.values()).issubset(LOCAL_ONLY_BINARIES))
        self.assertTrue(all(registry.is_local_workspace_tool(key) for key in ADVANCED_TOOL_CONFIGS))

    def test_local_workspace_guardian_gate_skips_domain_scope_but_keeps_confirmation(self):
        from unittest.mock import patch
        from guardian import guardian
        from parser.dictionary import Intent

        intent = Intent(
            tool="sbom_scan",
            target=r"C:\\Users\\test\\Project",
            description="Generate a software bill of materials",
            risk="active",
            raw_phrase="run syft on local project",
            extra={},
        )
        with (
            patch.object(guardian, "check_scope") as check_scope,
            patch.object(guardian, "record_decision"),
        ):
            self.assertTrue(guardian.gate(intent, confirm_callback=lambda _intent: True, skip_scope=True))
        check_scope.assert_not_called()

    def test_local_workspace_guardian_cannot_skip_protected_asset_deny_rule(self):
        from unittest.mock import patch
        from guardian import guardian
        from parser.dictionary import Intent

        intent = Intent(
            tool="sbom_scan",
            target="protected.oposite.local",
            description="Generate a software bill of materials",
            risk="active",
            raw_phrase="run syft on local project",
            extra={},
        )
        with (
            patch.object(guardian, "is_protected_target", return_value=True),
            patch.object(guardian, "check_scope") as check_scope,
            patch.object(guardian, "_audit"),
            patch.object(guardian, "record_decision"),
        ):
            self.assertFalse(guardian.gate(intent, confirm_callback=lambda _intent: True, skip_scope=True))
        check_scope.assert_not_called()

    def test_advanced_adapter_refuses_non_local_execution(self):
        from unittest.mock import patch
        from engine.adapters.advanced_local import make_local_adapter

        with (
            patch.dict("os.environ", {"OPOSITE_LOCAL_ONLY": ""}),
            patch("engine.adapters.advanced_local.subprocess.run") as run,
        ):
            result = make_local_adapter("syft")("C:/workspace/project")
        self.assertFalse(result.ok)
        self.assertIn("local desktop", result.error)
        run.assert_not_called()

    def test_all_tools_have_an_english_help_phrase(self):
        from parser.dictionary import list_supported_phrases
        phrases = list_supported_phrases()
        for binary in ADVANCED_TOOL_CONFIGS.values():
            with self.subTest(binary=binary):
                self.assertTrue(any(phrase.startswith(f"run {binary} on ") for phrase in phrases))

if __name__ == "__main__":
    unittest.main()
