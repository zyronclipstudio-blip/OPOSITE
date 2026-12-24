"""Regression tests for the Windows-only, local-first OPOSITE experience."""

from __future__ import annotations

import re
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
HOME_SOURCE = (ROOT / "site" / "pages" / "index.js").read_text(encoding="utf-8")
APP_SOURCE = (ROOT / "site" / "pages" / "app.js").read_text(encoding="utf-8")
DOWNLOAD_SOURCE = (ROOT / "site" / "pages" / "download.js").read_text(encoding="utf-8")
README_SOURCE = (ROOT / "README.md").read_text(encoding="utf-8")
MCP_SETUP_SOURCE = (ROOT / "docs" / "mcp-setup.md").read_text(encoding="utf-8")
BUILD_SOURCE = (ROOT / "build.md").read_text(encoding="utf-8")
DESKTOP_SOURCE = (ROOT / "gui" / "oposite_gui.py").read_text(encoding="utf-8")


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
    def test_homepage_advertises_the_existing_tool_catalogue(self):
        catalog = _catalog(HOME_SOURCE)
        self.assertEqual(set(catalog), {"standard", "pro", "pro_max"})
        self.assertEqual(sum(len(names) for names in catalog.values()), 106)
        for tier, names in catalog.items():
            with self.subTest(tier=tier):
                self.assertTrue(names)
                self.assertEqual(len(names), len(set(names)))

    def test_homepage_primary_action_downloads_desktop_app(self):
        self.assertIn('<Link href="/download" className="btn">', HOME_SOURCE)
        self.assertIn("Download OPOSITE for Windows", HOME_SOURCE)
        self.assertNotIn('<Link href="/app"', HOME_SOURCE)

    def test_browser_workspace_no_longer_exposes_online_terminal(self):
        self.assertIn("The browser terminal has been retired.", APP_SOURCE)
        self.assertIn("Windows 10 or Windows 11", APP_SOURCE)
        self.assertIn("not an Android or mobile app", APP_SOURCE)
        self.assertIn('href="/download"', APP_SOURCE)
        self.assertNotIn("API_BASE", APP_SOURCE)
        self.assertNotIn("fetch(", APP_SOURCE)

    def test_download_page_offers_only_the_windows_installer(self):
        self.assertIn(
            'https://github.com/zyronclipstudio-blip/OPOSITE/releases/latest/download/OPOSITE-Setup.exe',
            DOWNLOAD_SOURCE,
        )
        self.assertIn("Download for Windows", DOWNLOAD_SOURCE)
        self.assertNotIn("OPOSITE.zip", DOWNLOAD_SOURCE)
        self.assertNotIn("portable ZIP", DOWNLOAD_SOURCE)
        self.assertNotIn("extract the complete ZIP folder", DOWNLOAD_SOURCE)
        self.assertNotIn("OPOSITE.zip", README_SOURCE)
        self.assertNotIn("portable ZIP", MCP_SETUP_SOURCE)
        self.assertIn("same installer silently", BUILD_SOURCE)
        self.assertIn("publishes only `OPOSITE-Setup.exe`", BUILD_SOURCE)
        self.assertIn("OPOSITE-Setup.exe", DESKTOP_SOURCE)
        self.assertNotIn("OPOSITE.zip", DESKTOP_SOURCE)

    def test_desktop_gui_uses_the_local_cli_engine(self):
        self.assertIn("from cli import handle_input", DESKTOP_SOURCE)
        self.assertIn("self._work_queue", DESKTOP_SOURCE)
        self.assertIn("threading.Thread", DESKTOP_SOURCE)

    def test_optional_connectivity_checks_are_scheduled_after_window_creation(self):
        self.assertIn("self.root.after(400, self._check_for_update)", DESKTOP_SOURCE)
        self.assertIn("self.root.after(600, self._check_connectivity)", DESKTOP_SOURCE)
        self.assertIn("def _check_connectivity_worker(self):", DESKTOP_SOURCE)
        self.assertIn("def _show_offline_notice(self):", DESKTOP_SOURCE)

    def test_desktop_update_fallback_uses_railway_not_vercel(self):
        self.assertIn(
            '_DOWNLOAD_PAGE = "https://oposite-production.up.railway.app/download/"',
            DESKTOP_SOURCE,
        )
        self.assertNotIn("vercel.app", DESKTOP_SOURCE.lower())


if __name__ == "__main__":
    unittest.main()
