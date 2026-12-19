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

    def test_every_binary_name_is_nonempty_and_not_a_tier_placeholder(self):
        for name, binary in registry._BINARY_NAMES.items():
            with self.subTest(tool=name):
                self.assertIsInstance(binary, str)
                self.assertTrue(binary.strip())
                self.assertNotIn(binary, {"standard", "pro", "pro_max"})

    def test_all_explicit_tiers_are_supported(self):
        for name, tier in registry._TIERS.items():
            with self.subTest(tool=name):
                self.assertIn(name, registry._REGISTRY)
                self.assertIn(tier, {"standard", "pro", "pro_max"})


if __name__ == "__main__":
    unittest.main()
