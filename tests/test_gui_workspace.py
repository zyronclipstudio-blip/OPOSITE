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
            'CARD = "#151a20"',
            'CARD_BORDER = "#6b5528"',
            'CARD_ALT = "#1c242d"',
            'GOLD_SOFT = "#ead18c"',
        ):
            with self.subTest(token=token):
                self.assertIn(token, theme_source)
        self.assertIn("_CARD = theme.CARD", workspace_source)
        self.assertIn("_CARD_BORDER = theme.CARD_BORDER", workspace_source)
        self.assertIn("highlightbackground=_CARD_BORDER", workspace_source)
        self.assertIn("KaliCatalogWindow(self, embedded=True)", tools_source)
        self.assertIn("bg=theme.CARD", catalog_source)
        self.assertIn("highlightbackground=theme.CARD_BORDER", catalog_source)
        self.assertIn("fg=theme.GOLD_SOFT", catalog_source)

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

    def test_native_workbench_contains_editor_shell_and_terminal(self):
        source = (ROOT / "gui" / "workspace.py").read_text(encoding="utf-8")
        self.assertIn("tk.PanedWindow", source)
        self.assertIn("ttk.Treeview", source)
        self.assertIn("READ-ONLY PREVIEW", source)
        self.assertIn("LOCAL EXECUTION", source)
        self.assertIn("GUARDIAN GATE ON", source)
        self.assertIn("ACTIVE TARGET:", source)
        self.assertIn("self.app._header = top", source)
        self.assertIn('self._action(top_actions, "Dashboard", self.app._open_dashboard)', source)
        self.assertNotIn('self._action(top_actions, "Tools"', source)
        self.assertNotIn('self._action(top_actions, "Scope"', source)
        self.assertNotIn('self._action(top_actions, "History"', source)
        self.assertNotIn('self._action(top_actions, "Settings"', source)
        self.assertIn("_CARD_BORDER = theme.CARD_BORDER", source)
        self.assertIn('CARD_BORDER = "#6b5528"', (ROOT / "gui" / "theme.py").read_text(encoding="utf-8"))
        self.assertIn("def show_section(self, title: str, subtitle: str):", source)
        section_source = source[source.index("    def show_section("):source.index("    def _show_welcome(")]
        self.assertIn("return page", section_source)
        self.assertNotIn("card = tk.Frame(", section_source)
        app_source = (ROOT / "gui" / "oposite_gui.py").read_text(encoding="utf-8")
        tools_start = app_source.index("    def _open_tools_panel(")
        tools_end = app_source.find("\n    def ", tools_start + 5)
        tools_body = app_source[tools_start:tools_end if tools_end >= 0 else len(app_source)]
        self.assertIn("self.workspace.show_section(", tools_body)
        app_source = (ROOT / "gui" / "oposite_gui.py").read_text(encoding="utf-8")
        for section in ("_open_scope_manager", "_open_history_search", "_open_dashboard", "_open_settings"):
            with self.subTest(section=section):
                start = app_source.index(f"    def {section}(")
                next_method = app_source.find("\n    def ", start + 5)
                body = app_source[start:next_method if next_method >= 0 else len(app_source)]
                self.assertIn("self.workspace.show_section(", body)
                if section == "_open_history_search":
                    self.assertIn("win2 = tk.Toplevel(win)", body)
                else:
                    self.assertNotIn("tk.Toplevel(", body)
                self.assertIn("bg=_CARD", body)
                self.assertIn("highlightbackground=_CARD_BORDER", body)
                if section == "_open_settings":
                    self.assertIn("grid.pack(fill=tk.BOTH, expand=True)", body)
                    self.assertIn("def make_card(", body)
                    self.assertIn("card.grid(", body)
                else:
                    self.assertIn("content.pack(fill=tk.BOTH, expand=True", body)
        self.assertIn("height=94", source)
        tools_source = (ROOT / "gui" / "tools_panel.py").read_text(encoding="utf-8")
        self.assertIn("class ToolsPanel(tk.Frame):", tools_source)
        self.assertIn("self._tools_panel.pack(fill=tk.BOTH, expand=True)", app_source)
        self.assertIn("self._loaded_dirs.add(item_id)", source)


if __name__ == "__main__":
    unittest.main()
