"""Free public-beta access policy for all published Kali catalogue tiers."""
import unittest

from gui import theme


class FreeBetaAccessTests(unittest.TestCase):
    def test_free_beta_is_enabled(self):
        self.assertTrue(theme.is_free_beta())

    def test_standard_pro_and_pro_max_are_unlocked_without_a_license(self):
        self.assertEqual(set(theme.get_unlocked_tiers()), {"standard", "pro", "pro_max"})

    def test_beta_unlocks_only_the_three_known_catalogue_tiers(self):
        self.assertEqual(set(theme.get_unlocked_tiers()), {"standard", "pro", "pro_max"})


if __name__ == "__main__":
    unittest.main()
