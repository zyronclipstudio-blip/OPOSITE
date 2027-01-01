"""Free public-beta access policy: released Standard, Pro and Pro Max tools are unlocked."""

import unittest
from unittest.mock import patch

from engine import registry
from gui import theme


class FreeBetaAccessTests(unittest.TestCase):
    def test_free_beta_is_enabled(self):
        self.assertTrue(theme.is_free_beta())

    def test_all_released_tiers_are_unlocked_without_a_license(self):
        self.assertEqual(set(theme.get_unlocked_tiers()), {"standard", "pro", "pro_max"})

    def test_every_pro_tool_passes_the_registry_access_gate(self):
        pro_tools = [
            tool for tool in registry._REGISTRY
            if registry.tier_for(tool) == "pro"
        ]
        self.assertEqual(len(pro_tools), 50)
        for tool in pro_tools:
            with self.subTest(tool=tool):
                self.assertEqual(registry.tier_access_error(tool), "")

    def test_pro_max_is_unlocked_during_the_free_testing_period(self):
        with patch.dict(registry._TIERS, {"future_pro_max_tool": "pro_max"}):
            self.assertEqual(registry.tier_access_error("future_pro_max_tool"), "")


if __name__ == "__main__":
    unittest.main()
