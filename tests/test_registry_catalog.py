"""Catalog integrity checks: every advertised tool must resolve to a real adapter and binary."""

import unittest

from engine import registry


class RegistryCatalogTests(unittest.TestCase):
    def test_every_registered_tool_has_a_binary(self):
        self.assertEqual(set(registry._REGISTRY), set(registry._BINARY_NAMES))
        self.assertEqual(len(registry._REGISTRY), 106)

    def test_every_registered_tool_has_a_callable_adapter(self):
        for name, handler in registry._REGISTRY.items():
            with self.subTest(tool=name):
                self.assertTrue(callable(handler), f"{name} has no callable adapter")

    def test_binary_backed_and_pure_python_tools_are_explicit(self):
        pure_python = {"exposure_scan", "cert_transparency_scan", "phone_scan"}
        actual_pure_python = {
            name for name, binary in registry._BINARY_NAMES.items()
            if binary is None
        }
        self.assertEqual(actual_pure_python, pure_python)

        for name, binary in registry._BINARY_NAMES.items():
            with self.subTest(tool=name):
                if binary is not None:
                    self.assertIsInstance(binary, str)
                    self.assertTrue(binary.strip())
                    self.assertNotIn(binary, {"standard", "pro", "pro_max"})

    def test_product_tiers_do_not_change_existing_worker_placement(self):
        self.assertEqual(registry.tier_for("username_scan"), "standard")
        self.assertEqual(registry.worker_tier_for("username_scan"), "pro")
        self.assertEqual(registry.tier_for("dom_webapp_scan"), "standard")
        self.assertEqual(registry.worker_tier_for("dom_webapp_scan"), "pro")

    def test_all_explicit_tiers_are_supported(self):
        for name, tier in registry._TIERS.items():
            with self.subTest(tool=name):
                self.assertIn(name, registry._REGISTRY)
                self.assertIn(tier, {"standard", "pro", "pro_max"})

        counts = {
            tier: sum(1 for name in registry._REGISTRY if registry.tier_for(name) == tier)
            for tier in ("standard", "pro", "pro_max")
        }
        self.assertEqual(counts, {"standard": 106, "pro": 0, "pro_max": 0})


if __name__ == "__main__":
    unittest.main()
