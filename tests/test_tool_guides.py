"""Coverage tests for the package-specific Kali help guides."""

import unittest

from engine.kali_catalog import KALI_MANUAL_PROBE_REASONS, KALI_PACKAGE_TIERS, KaliTool
from engine.tool_guides import build_tool_guide


class ToolGuideTests(unittest.TestCase):
    def test_every_approved_package_has_a_guide(self):
        self.assertEqual(len(KALI_PACKAGE_TIERS), 42)
        for package, tier in KALI_PACKAGE_TIERS.items():
            with self.subTest(package=package):
                guide = build_tool_guide(KaliTool(
                    package=package,
                    name=package,
                    description="Reviewed Kali package.",
                    category="Security testing",
                    tier=tier,
                ))
                self.assertEqual(guide["package"], package)
                self.assertEqual(guide["tier"], tier)
                self.assertTrue(guide["package_files_command"].startswith("dpkg-query -L "))
                self.assertTrue(guide["man_page_command"].startswith("man "))

    def test_help_commands_only_come_from_fixed_verified_probes(self):
        for package, tier in KALI_PACKAGE_TIERS.items():
            guide = build_tool_guide(KaliTool(
                package=package, name=package, description="Reviewed package.",
                category="Security testing", tier=tier,
            ))
            for check in guide["safe_checks"]:
                self.assertIn(check["kind"], {"help", "version"})
                self.assertTrue(check["argv"])
                self.assertEqual(check["display"], " ".join(check["argv"]))

    def test_manual_only_packages_explain_why_no_probe_is_run(self):
        for package, reason in KALI_MANUAL_PROBE_REASONS.items():
            guide = build_tool_guide(KaliTool(
                package=package, name=package, description="Reviewed package.",
                category="Security testing", tier=KALI_PACKAGE_TIERS[package],
            ))
            self.assertFalse(guide["has_verified_cli_probe"])
            self.assertEqual(guide["manual_reason"], reason)

    def test_guide_does_not_invent_active_target_commands(self):
        guide = build_tool_guide(KaliTool(
            package="nmap", name="Nmap", description="Network scanner.",
            category="Network testing", tier="standard",
        ))
        self.assertNotIn("example.com", str(guide))
        self.assertNotIn("zclip.com", str(guide))


if __name__ == "__main__":
    unittest.main()
