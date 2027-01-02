"""Regression tests for the Windows-only, local-first OPOSITE experience."""

from __future__ import annotations

import re
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
HOME_SOURCE = (ROOT / "site" / "pages" / "index.js").read_text(encoding="utf-8")
APP_SOURCE = (ROOT / "site" / "pages" / "app.js").read_text(encoding="utf-8")
DOWNLOAD_SOURCE = (ROOT / "site" / "pages" / "download.js").read_text(encoding="utf-8")
DESKTOP_SOURCE = (ROOT / "gui" / "oposite_gui.py").read_text(encoding="utf-8")
TOOLS_PANEL_SOURCE = (ROOT / "gui" / "tools_panel.py").read_text(encoding="utf-8")
KALI_CATALOG_SOURCE = (ROOT / "gui" / "kali_catalog_window.py").read_text(encoding="utf-8")


def _catalog(source: str) -> dict[str, set[str]]:
    match = re.search(
        r"const CATALOG = \{(.*?)^\};",
        source,
        flags=re.MULTILINE | re.DOTALL,
    )
    if not match:
        raise AssertionError("Could not find the homepage tool catalogue.")
    result: dict[str, set[str]] = {}
    for tier, values in re.findall(
        r"^\s*(standard|pro|pro_max):\s*\[(.*?)\],?\s*$",
        match.group(1),
        flags=re.MULTILINE | re.DOTALL,
    ):
        result[tier] = set(re.findall(r'"([^"]+)"', values))
    return result


class WindowsDesktopExperienceTests(unittest.TestCase):
    def test_homepage_uses_local_kali_catalogue_not_server_registry(self):
        self.assertNotIn("/api/catalog", HOME_SOURCE)
        self.assertIn("The catalogue lives on your PC", HOME_SOURCE)
        self.assertIn("official Kali Linux package metadata", HOME_SOURCE)
        self.assertIn("OPOSITE does not execute scanners", HOME_SOURCE)

    def test_homepage_primary_action_downloads_desktop_app(self):
        self.assertIn('<Link href="/download" className="btn">', HOME_SOURCE)
        self.assertIn("Download OPOSITE for Windows", HOME_SOURCE)
        self.assertNotIn('<Link href="/app"', HOME_SOURCE)

    def test_browser_workspace_no_longer_exposes_online_terminal(self):
        self.assertIn("The browser workspace has been retired.", APP_SOURCE)
        self.assertIn("Windows 10 or Windows 11", APP_SOURCE)
        self.assertIn('httpEquiv="refresh"', APP_SOURCE)
        self.assertIn('content="0;url=/download"', APP_SOURCE)
        self.assertNotIn("API_BASE", APP_SOURCE)
        self.assertNotIn("fetch(", APP_SOURCE)

    def test_download_page_offers_installer_and_portable_zip(self):
        self.assertIn(
            'https://github.com/zyronclipstudio-blip/OPOSITE/releases/latest/download/OPOSITE-Setup.exe',
            DOWNLOAD_SOURCE,
        )
        self.assertIn(
            'https://github.com/zyronclipstudio-blip/OPOSITE/releases/latest/download/OPOSITE-Portable.zip',
            DOWNLOAD_SOURCE,
        )
        self.assertIn("Download installer", DOWNLOAD_SOURCE)
        self.assertIn("Download portable ZIP", DOWNLOAD_SOURCE)
        self.assertIn("Extract the folder, then run OPOSITE.exe", DOWNLOAD_SOURCE)

    def test_tools_page_uses_embedded_kali_catalogue_not_legacy_registry(self):
        self.assertIn("KaliCatalogWindow(", TOOLS_PANEL_SOURCE)
        self.assertIn("embedded=True", TOOLS_PANEL_SOURCE)
        self.assertIn("on_setup=on_setup", TOOLS_PANEL_SOURCE)
        self.assertNotIn("from engine import registry", TOOLS_PANEL_SOURCE)
        self.assertIn("embedded: bool = False", KALI_CATALOG_SOURCE)
        self.assertIn("self.win = master if embedded else tk.Toplevel(master)", KALI_CATALOG_SOURCE)

    def test_desktop_gui_manages_kali_but_does_not_execute_scanners(self):
        self.assertNotIn("from cli import handle_input", DESKTOP_SOURCE)
        self.assertNotIn("registry.run(", DESKTOP_SOURCE)
        self.assertIn("self._tools_panel = ToolsPanel(host, on_setup=self._open_kali_setup)", DESKTOP_SOURCE)
        self.assertIn("self._tools_panel.pack(fill=tk.BOTH, expand=True)", DESKTOP_SOURCE)
        self.assertIn("Open Kali terminal", KALI_CATALOG_SOURCE)

    def test_optional_connectivity_checks_are_scheduled_after_window_creation(self):
        self.assertIn("self.root.after(400, self._check_for_update)", DESKTOP_SOURCE)
        self.assertIn("self.root.after(600, self._check_connectivity)", DESKTOP_SOURCE)
        self.assertIn("def _check_connectivity_worker(self):", DESKTOP_SOURCE)
        self.assertIn("def _show_offline_notice(self):", DESKTOP_SOURCE)

    def test_desktop_update_fallback_uses_railway_not_vercel(self):
        self.assertIn(
            '_DOWNLOAD_PAGE = "https://oposite-production-390b0051.up.railway.app/download/"',
            DESKTOP_SOURCE,
        )
        self.assertNotIn("vercel.app", DESKTOP_SOURCE.lower())


if __name__ == "__main__":
    unittest.main()
