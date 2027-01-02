"""Safety and regression tests for OPOSITE's native workspace explorer."""

import tempfile
import unittest
from pathlib import Path

from gui.workspace import is_safe_text_file, read_text_preview


ROOT = Path(__file__).resolve().parents[1]


class WorkspaceFilePreviewTests(unittest.TestCase):
    def test_reads_small_utf8_text_without_modifying_it(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "sample.py"
            path.write_bytes(b"print('local only')\n")
            before = path.read_bytes()

            self.assertEqual(read_text_preview(path), "print('local only')\n")
            self.assertEqual(path.read_bytes(), before)

    def test_rejects_environment_and_private_key_files(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for name in (".env", ".env.production", "id_rsa", "server.pem", "app.key"):
                path = root / name
                path.write_text("not displayed", encoding="utf-8")
                with self.subTest(name=name):
                    self.assertFalse(is_safe_text_file(path))
                    with self.assertRaises(ValueError):
                        read_text_preview(path)

    def test_rejects_common_credential_stores_and_private_key_formats(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            denied = (
                root / ".netrc",
                root / ".npmrc",
                root / ".pypirc",
                root / ".git-credentials",
                root / "service-account.json",
                root / "client.ppk",
                root / "state.tfstate",
                root / ".aws" / "credentials",
                root / ".ssh" / "config",
                root / ".config" / "gcloud" / "application_default_credentials.json",
            )
            for path in denied:
                with self.subTest(path=str(path)):
                    path.parent.mkdir(parents=True, exist_ok=True)
                    path.write_text("sensitive", encoding="utf-8")
                    self.assertFalse(is_safe_text_file(path))
                    with self.assertRaises(ValueError):
                        read_text_preview(path)

    def test_rejects_symlinked_preview_files(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            target = root / "safe.txt"
            target.write_text("safe", encoding="utf-8")
            link = root / "linked.txt"
            try:
                link.symlink_to(target)
            except (OSError, NotImplementedError):
                self.skipTest("Symlink creation is not permitted in this environment.")
            self.assertFalse(is_safe_text_file(link))
            with self.assertRaises(ValueError):
                read_text_preview(link)

    def test_rejects_files_larger_than_one_megabyte(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "large.txt"
            path.write_bytes(b"a" * (1_000_001))
            with self.assertRaisesRegex(ValueError, "1 MB"):
                read_text_preview(path)

    def test_rejects_binary_and_non_utf8_files(self):
        with tempfile.TemporaryDirectory() as directory:
            binary = Path(directory) / "image.bin"
            binary.write_bytes(b"\x00\x01")
            invalid = Path(directory) / "invalid.txt"
            invalid.write_bytes(b"\xff\xfe")
            with self.assertRaisesRegex(ValueError, "binary"):
                read_text_preview(binary)
            with self.assertRaisesRegex(ValueError, "UTF-8"):
                read_text_preview(invalid)

    def test_workspace_uses_shared_graphite_and_gold_card_surfaces(self):
        theme_source = (ROOT / "gui" / "theme.py").read_text(encoding="utf-8")
        workspace_source = (ROOT / "gui" / "workspace.py").read_text(encoding="utf-8")
        tools_source = (ROOT / "gui" / "tools_panel.py").read_text(encoding="utf-8")
        catalog_source = (ROOT / "gui" / "kali_catalog_window.py").read_text(encoding="utf-8")
        for token in (
            'CARD = "#111a24"',
            'CARD_BORDER = "#695326"',
            'CARD_ALT = "#172432"',
            'GOLD_SOFT = "#f0d58c"',
        ):
            with self.subTest(token=token):
                self.assertIn(token, theme_source)
        self.assertIn("_CARD = theme.CARD", workspace_source)
        self.assertIn("_CARD_BORDER = theme.CARD_BORDER", workspace_source)
        self.assertIn("highlightbackground=_CARD_BORDER", workspace_source)
        self.assertIn("KaliCatalogWindow(", tools_source)
        self.assertIn("embedded=True", tools_source)
        self.assertIn("on_setup=on_setup", tools_source)
        self.assertIn("bg=theme.CARD", catalog_source)
        self.assertIn("highlightbackground=theme.CARD_BORDER", catalog_source)
        self.assertIn("fg=theme.GOLD_SOFT", catalog_source)

    def test_shared_compact_rounded_visual_system_is_used(self):
        theme_source = (ROOT / "gui" / "theme.py").read_text(encoding="utf-8")
        workspace_source = (ROOT / "gui" / "workspace.py").read_text(encoding="utf-8")
        catalog_source = (ROOT / "gui" / "kali_catalog_window.py").read_text(encoding="utf-8")
        app_source = (ROOT / "gui" / "oposite_gui.py").read_text(encoding="utf-8")

        for token in (
            "SPACE_XS = 4",
            "RADIUS_CONTROL = 6",
            "RADIUS_CARD = 9",
            "class RoundedFrame(tk.Frame)",
            "def configure_widget_styles(root)",
        ):
            with self.subTest(token=token):
                self.assertIn(token, theme_source)

        self.assertIn("theme.RoundedFrame(", workspace_source)
        self.assertIn("theme.RoundedFrame(", catalog_source)
        self.assertGreaterEqual(app_source.count("theme.RoundedFrame("), 10)

    def test_gui_smoke_automation_verifies_real_workspace_sections(self):
        workspace = (ROOT / "gui" / "workspace.py").read_text(encoding="utf-8")
        self.assertIn("def _record_smoke_section", workspace)
        self.assertIn("self._record_smoke_section(title)", workspace)
        self.assertIn('self._record_smoke_section("Welcome")', workspace)
        self.assertIn("OPOSITE_GUI_SMOKE_STATE_FILE", workspace)

        workflow = (ROOT / ".github" / "workflows" / "windows-visual-smoke.yml").read_text(encoding="utf-8")
        for expected in (
            'Open-Nav "tools" 23 90 "Tools catalogue"',
            'Open-Nav "scope" 23 244 "Authorized scope"',
            'Open-Nav "history" 23 166 "Run history"',
            'Open-Nav "dashboard" -60 22 "Security dashboard"',
            'Open-Nav "settings" 23 603 "Settings"',
        ):
            with self.subTest(expected=expected):
                self.assertIn(expected, workflow)
        self.assertIn("ClickClient($main, $clickX, $clickY)", workflow)
        self.assertIn('Wait-ForSection "Tools catalogue"', workflow)
        self.assertIn('Wait-ForSection "Run history"', workflow)
        self.assertNotIn("($rootBounds.Top + 175)", workflow)
        self.assertNotIn("($rootBounds.Top + 123)", workflow)
        self.assertIn('if ($expectedSection -eq "Tools catalogue")', workflow)
        self.assertIn("Start-Sleep -Seconds 2", workflow)

        demo = (ROOT / "scripts" / "capture_marketing_demo.ps1").read_text(encoding="utf-8")
        self.assertIn('Show-Section "Tools catalogue" 23 90 9', demo)
        self.assertIn('"Tools catalogue"', demo)
        self.assertIn("OPOSITE_GUI_SMOKE_STATE_FILE", demo)

    def test_workspace_is_a_tool_manager_without_an_oposite_command_terminal(self):
        source = (ROOT / "gui" / "workspace.py").read_text(encoding="utf-8")
        self.assertIn("self.editor = tk.Frame(editor_area, bg=_BG)", source)
        self.assertIn("def show_section(self, title: str, subtitle: str):", source)
        self.assertNotIn("self.app.entry =", source)
        self.assertNotIn("self.app.output =", source)
        self.assertNotIn("LOCAL EXECUTION", source)
        self.assertIn("AUTHORIZED USE ONLY", source)
        self.assertIn("ACTIVE TARGET:", source)
        self.assertIn("def _record_smoke_section", source)
        app_source = (ROOT / "gui" / "oposite_gui.py").read_text(encoding="utf-8")
        self.assertNotIn("from cli import handle_input", app_source)
        self.assertNotIn("def _run_command(", app_source)
        self.assertNotIn("def _run_recheck_headless(", app_source)


if __name__ == "__main__":
    unittest.main()
