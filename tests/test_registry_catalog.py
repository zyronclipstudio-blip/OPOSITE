"""Catalog integrity checks: every advertised tool must resolve to a real adapter and binary."""

import unittest

from engine import registry


class RegistryCatalogTests(unittest.TestCase):
    def test_local_file_and_image_tools_are_classified_as_local_workspace_tools(self):
        expected = {
            "hash_crack_scan", "code_scan", "dependency_scan", "python_code_scan",
            "go_code_scan", "node_code_scan", "ruby_code_scan", "iac_scan",
            "mobile_scan", "secret_scan", "sbom_scan", "image_vulnerability_scan",
        }
        for tool in expected:
            with self.subTest(tool=tool):
                self.assertTrue(registry.is_local_workspace_tool(tool))

    def test_every_registered_tool_has_a_binary(self):
        self.assertEqual(set(registry._REGISTRY), set(registry._BINARY_NAMES))
        self.assertEqual(len(registry._REGISTRY), 150)

    def test_every_registered_tool_has_a_callable_adapter(self):
        for name, handler in registry._REGISTRY.items():
            with self.subTest(tool=name):
                self.assertTrue(callable(handler), f"{name} has no callable adapter")

    def test_binary_backed_and_pure_python_tools_are_explicit(self):
        no_installer = {
            name for name, binary in registry._BINARY_NAMES.items()
            if binary is None
        }
        self.assertEqual(no_installer, {"exposure_scan", "cert_transparency_scan", "phone_scan"})
        self.assertEqual(
            {name for name in no_installer if name != "phone_scan"},
            {"exposure_scan", "cert_transparency_scan"},
        )
        self.assertIsNone(registry.binary_for("phone_scan"))
        self.assertTrue(registry.is_local_workspace_tool("phone_scan"))
        self.assertFalse(registry.is_paused("phone_scan"))

        for name, binary in registry._BINARY_NAMES.items():
            with self.subTest(tool=name):
                if binary is not None:
                    self.assertIsInstance(binary, str)
                    self.assertTrue(binary.strip())
                    self.assertNotIn(binary, {"standard", "pro", "pro_max"})

    def test_all_explicit_tiers_are_supported(self):
        for name, tier in registry._TIERS.items():
            with self.subTest(tool=name):
                self.assertIn(name, registry._REGISTRY)
                self.assertIn(tier, {"standard", "pro", "pro_max"})

        counts = {
            tier: sum(1 for name in registry._REGISTRY if registry.tier_for(name) == tier)
            for tier in ("standard", "pro", "pro_max")
        }
        self.assertEqual(counts, {"standard": 50, "pro": 35, "pro_max": 65})


if __name__ == "__main__":
    unittest.main()
