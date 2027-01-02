"""Regression checks for the Kali-backed package catalogue UI."""

import unittest
from pathlib import Path

from engine.kali_catalog import KaliTool, _has_offensive_purpose
from gui.kali_catalog_window import KaliCatalogWindow


ROOT = Path(__file__).resolve().parents[1]


class ToolWiringCompletenessTests(unittest.TestCase):
    def test_kali_tool_model_exposes_the_metadata_needed_by_the_catalogue(self):
        tool = KaliTool(
            package="nmap",
            name="Nmap",
            description="Network exploration and security auditing.",
            category="Reconnaissance",
            tier="standard",
            version="7.95",
            homepage="https://nmap.org",
        )
        data = tool.to_dict()
        for field in ("package", "name", "description", "category", "tier", "version", "homepage"):
            with self.subTest(field=field):
                self.assertTrue(data[field])

    def test_main_tools_page_is_the_embedded_kali_catalogue(self):
        panel = (ROOT / "gui" / "tools_panel.py").read_text(encoding="utf-8")
        self.assertIn("KaliCatalogWindow(", panel)
        self.assertIn("embedded=True", panel)
        self.assertIn("on_setup=on_setup", panel)
        self.assertNotIn("from engine import registry", panel)
        self.assertNotIn("registry.run(", panel)

    def test_catalogue_displays_package_source_and_install_guidance(self):
        source = (ROOT / "gui" / "kali_catalog_window.py").read_text(encoding="utf-8")
        for expected in (
            "Kali package",
            "Kali version:",
            "verify_package",
            "kali-tool-verification.json",
            "Upstream:",
            "Install command",
            "sudo apt-get install --no-install-recommends",
            "man {tool.package}",
            "Open tool guide",
            "Download selected",
            "Install / update selected",
            "Verify selected",
        ):
            with self.subTest(expected=expected):
                self.assertIn(expected, source)

    def test_catalogue_requires_explicit_selection_and_has_no_bulk_download(self):
        source = (ROOT / "gui" / "kali_catalog_window.py").read_text(encoding="utf-8")
        self.assertNotIn("Download all catalogue tools", source)
        self.assertNotIn("def _download_all", source)

    def test_kali_setup_uses_single_switch_and_cyber_activity_panel(self):
        source = (ROOT / "gui" / "oposite_gui.py").read_text(encoding="utf-8")
        self.assertIn("POWER  /  ON", source)
        self.assertIn("SYSTEM INITIALIZATION  /  LIVE", source)
        self.assertIn("def set_activity(active):", source)
        self.assertNotIn('text="Set up Kali Linux"', source)
        self.assertNotIn('text="Open Kali Linux"', source)

    def test_help_center_can_search_and_open_individual_tool_guides(self):
        source = (ROOT / "gui" / "oposite_gui.py").read_text(encoding="utf-8")
        self.assertIn("FIND A TOOL GUIDE", source)
        self.assertIn("guide_search.trace_add", source)
        self.assertIn("catalogue._show_guide(tools[package], page)", source)
        self.assertIn("Open selected guide", source)

    def test_catalogue_uses_offensive_kali_importer(self):
        self.assertEqual(KaliCatalogWindow.__name__, "KaliCatalogWindow")
        self.assertTrue(_has_offensive_purpose("nmap", "Network mapper"))
        self.assertFalse(_has_offensive_purpose("clamav", "Antivirus"))
