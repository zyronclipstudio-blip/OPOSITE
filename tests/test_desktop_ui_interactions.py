"""Windows-only interaction checks for OPOSITE's real desktop controls.

These tests open the actual Tkinter screens but never launch a scanner,
download a tool, or run an audit against a network target. Tool actions are
opened only as review dialogs; installation and execution remain untouched.
"""

from __future__ import annotations

import os
import tempfile
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

try:
    import tkinter as tk
    from tkinter import ttk
except ImportError:  # pragma: no cover - Tk may be absent on minimal Linux runners.
    tk = None
    ttk = None


_WINDOWS_GUI = os.name == "nt" and tk is not None and ttk is not None


@unittest.skipUnless(_WINDOWS_GUI, "Requires the Windows desktop runner.")
class DesktopInteractionSmokeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from gui.oposite_gui import OpositeApp

        cls.app_class = OpositeApp

    def setUp(self):
        self.root = tk.Tk()
        self.root.title("OPOSITE interaction test")
        self.root.geometry("1100x760+30+30")
        self.startup_patches = (
            mock.patch.object(self.app_class, "_maybe_show_terms", lambda _self: None),
            mock.patch.object(self.app_class, "_check_connectivity", lambda _self: None),
            mock.patch.object(self.app_class, "_check_for_update", lambda _self: None),
        )
        for patcher in self.startup_patches:
            patcher.start()
            self.addCleanup(patcher.stop)
        self.app = self.app_class(self.root)
        self.root.update()

    def tearDown(self):
        try:
            self.app.agent_center.shutdown(wait=False)
        except Exception:
            pass
        try:
            # OpositeApp has a recurring output-queue poll, and secondary
            # windows may have pending native-titlebar callbacks. Cancel all
            # Tk timers before destroying the root to keep test runs quiet.
            for callback in self.root.tk.call("after", "info"):
                try:
                    self.root.after_cancel(callback)
                except tk.TclError:
                    pass
            self.root.destroy()
        except tk.TclError:
            pass

    def _walk(self, widget):
        yield widget
        try:
            children = widget.winfo_children()
        except tk.TclError:
            return
        for child in children:
            yield from self._walk(child)

    def _top_levels(self):
        return [
            widget for widget in self._walk(self.root)
            if isinstance(widget, tk.Toplevel) and widget.winfo_exists()
        ]

    def _pump_until(self, predicate, timeout=8.0):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            self.root.update()
            if predicate():
                return True
            time.sleep(0.015)
        self.root.update()
        return bool(predicate())

    def test_every_primary_navigation_control_opens_its_destination(self):
        workspace = self.app.workspace
        canvases = [
            child for child in workspace.activity.winfo_children()
            if isinstance(child, tk.Canvas)
        ]
        self.assertEqual(len(canvases), 5)

        expected = (
            "Tools catalogue",
            "Archived run history",
            "Authorized scope",
            "Help center",
            "Settings",
        )
        for canvas, destination in zip(canvases, expected):
            with self.subTest(destination=destination):
                canvas.event_generate("<Button-1>", x=22, y=22)
                self.root.update()
                self.assertEqual(workspace.active_section, destination)
                self.assertIn(destination, workspace._welcome_tab.cget("text"))

        dashboard = next(
            widget for widget in self._walk(self.app._header_actions)
            if isinstance(widget, tk.Button) and widget.cget("text") == "Scope"
        )
        self.assertTrue(dashboard.cget("command"))
        dashboard.invoke()
        self.root.update()
        self.assertEqual(workspace.active_section, "Scope overview")

    def test_welcome_quick_actions_are_connected(self):
        with mock.patch("gui.oposite_gui.guardian.load_scope", return_value=[]):
            def buttons_by_label():
                return {
                    widget.cget("text").replace("  ›", ""): widget
                    for widget in self._walk(self.app.workspace.editor)
                    if isinstance(widget, tk.Button)
                }

            buttons = buttons_by_label()
            for label in ("Discover Tools", "Kali Linux Setup", "Authorized Scope", "Archived History"):
                self.assertIn(label, buttons)
                self.assertTrue(buttons[label].cget("command"))

            buttons["Discover Tools"].invoke()
            self.root.update()
            self.assertEqual(self.app.workspace.active_section, "Tools catalogue")
            self.app.workspace._show_welcome()
            self.root.update()

            buttons = buttons_by_label()
            buttons["Kali Linux Setup"].invoke()
            self.root.update()
            self.assertEqual(self.app.workspace.active_section, "Kali Linux setup")
            self.app.workspace._show_welcome()
            self.root.update()

            buttons = buttons_by_label()
            buttons["Authorized Scope"].invoke()
            self.root.update()
            self.assertEqual(self.app.workspace.active_section, "Authorized scope")
            self.app.workspace._show_welcome()
            self.root.update()

            buttons = buttons_by_label()
            buttons["Archived History"].invoke()
            self.root.update()
            self.assertEqual(self.app.workspace.active_section, "Archived run history")

            self.assertFalse(hasattr(self.app, "entry"), "The OPOSITE command runner must remain retired.")

    def test_scope_overview_manage_action_opens_scope_manager(self):
        with mock.patch("gui.oposite_gui.guardian.load_scope", return_value=[]):
            self.app._open_dashboard()
            self.root.update()
            button = next(
                widget for widget in self._walk(self.app.workspace.editor)
                if isinstance(widget, tk.Button)
                and widget.cget("text") == "Manage saved scope"
            )
            self.assertTrue(button.cget("command"))
            button.invoke()
            self.root.update()
            self.assertEqual(self.app.workspace.active_section, "Authorized scope")

    def test_project_folder_explorer_is_not_part_of_tool_manager_surface(self):
        workspace = self.app.workspace
        self.root.update()
        sidebar_buttons = [
            widget.cget("text")
            for widget in self._walk(workspace.sidebar)
            if isinstance(widget, tk.Button)
        ]
        self.assertFalse(any("Open Project Folder" in label for label in sidebar_buttons))
        self.assertFalse(workspace.tree_host.winfo_ismapped())
        self.assertTrue(workspace.welcome_actions.winfo_ismapped())

    def test_scope_add_active_and_remove_controls_are_wired(self):
        state = ["owned.example"]
        with (
            mock.patch("gui.oposite_gui.guardian.load_scope", side_effect=lambda: list(state)),
            mock.patch("gui.oposite_gui.guardian.add_to_scope", side_effect=lambda value: state.append(value)),
            mock.patch("gui.oposite_gui.guardian.remove_from_scope", side_effect=lambda value: state.remove(value)),
            mock.patch("gui.oposite_gui.messagebox.askyesno", return_value=True) as confirm,
        ):
            self.root.geometry("820x520+30+30")
            self.app._open_scope_manager()
            self.root.update()
            page = self.app.workspace.editor
            subtitle = next(
                widget for widget in self._walk(page)
                if isinstance(widget, tk.Label)
                and str(widget.cget("text")).startswith("Keep a record of systems")
            )
            note = next(
                widget for widget in self._walk(page)
                if isinstance(widget, tk.Label)
                and str(widget.cget("text")).startswith("Saved targets help organize")
            )
            for label in (subtitle, note):
                self.assertGreater(label.winfo_width(), 0)
                self.assertLessEqual(
                    int(label.cget("wraplength")),
                    label.winfo_width() + 2,
                    "Authorized-scope text must wrap within its actual width.",
                )
            entry = next(widget for widget in self._walk(page) if isinstance(widget, tk.Entry))
            listbox = next(widget for widget in self._walk(page) if isinstance(widget, tk.Listbox))
            buttons = {
                widget.cget("text"): widget
                for widget in self._walk(page) if isinstance(widget, tk.Button)
            }
            entry.insert(0, "second-owned.example")
            buttons["Authorize target"].invoke()
            self.assertIn("second-owned.example", state)
            confirm.assert_called_once()

            listbox.selection_set(0)
            buttons["Set as active target"].invoke()
            self.assertEqual(self.app.active_target, "owned.example")

            buttons["Remove selected"].invoke()
            self.assertNotIn("owned.example", state)
            self.assertIsNone(self.app.active_target)


    def test_history_search_and_compare_controls_render_records(self):
        entries = [
            {
                "timestamp": "2026-12-30T10:00:00",
                "tool": "nmap",
                "target": "owned.example",
                "outcome": "completed",
                "phrase": "scan ports",
                "summary": "Port 443 open",
            },
            {
                "timestamp": "2026-12-31T10:00:00",
                "tool": "nmap",
                "target": "owned.example",
                "outcome": "completed",
                "phrase": "scan ports",
                "summary": "Port 443 and 8443 open",
            },
        ]
        with mock.patch("gui.oposite_gui.history_mod.general_history", return_value=entries):
            self.app._open_history_search()
            self.root.update()
            widgets = list(self._walk(self.app.workspace.editor))
            search = next(widget for widget in widgets if isinstance(widget, tk.Entry))
            table = next(widget for widget in widgets if isinstance(widget, ttk.Treeview))
            self.assertEqual(len(table.get_children()), 2)
            search.insert(0, "owned.example")
            self.root.update()
            self.assertEqual(len(table.get_children()), 2)

            compare = next(
                widget for widget in widgets
                if isinstance(widget, tk.Button)
                and widget.cget("text") == "Compare latest two runs"
            )
            compare.invoke()
            self.root.update()
            self.assertTrue(any(
                window.title() == "Compare - nmap on owned.example"
                for window in self._top_levels()
            ))

    def test_scope_overview_shows_saved_records_without_claiming_health_status(self):
        with mock.patch(
            "gui.oposite_gui.guardian.load_scope",
            return_value=["owned.example"],
        ):
            self.app._open_dashboard()
            self.root.update()
            labels = [
                str(widget.cget("text"))
                for widget in self._walk(self.app.workspace.editor)
                if isinstance(widget, tk.Label)
            ]
            self.assertIn("SAVED TARGET RECORDS", labels)
            self.assertIn("1", labels)
            self.assertIn("owned.example", labels)
            self.assertTrue(any(
                "does not technically block out-of-scope commands in Kali" in value
                for value in labels
            ))
            self.assertFalse(any("82/100" in value for value in labels))

    def test_settings_descriptions_wrap_to_each_card_at_minimum_window_width(self):
        self.root.geometry("820x520+30+30")
        self.root.update()
        self.app._open_settings()
        self.root.update()
        descriptions = [
            widget for widget in self._walk(self.app.workspace.editor)
            if isinstance(widget, tk.Label)
            and str(widget.cget("text")).startswith((
                "Choose the accent used throughout OPOSITE.",
                "All released Standard and Pro tools are available",
            ))
        ]
        self.assertEqual(len(descriptions), 2)
        for label in descriptions:
            with self.subTest(text=label.cget("text")[:32]):
                self.assertGreater(label.winfo_width(), 0)
                self.assertLessEqual(
                    int(label.cget("wraplength")),
                    label.winfo_width() + 2,
                    "Settings text must wrap to the available card width.",
                )

    def test_settings_buttons_are_clickable_without_writing_user_settings(self):
        with (
            mock.patch("gui.oposite_gui.theme.set_accent") as set_accent,
            mock.patch("gui.oposite_gui.messagebox.showinfo"),
            mock.patch("gui.oposite_gui.colorchooser.askcolor", return_value=(None, None)),
            mock.patch("gui.oposite_gui.filedialog.asksaveasfilename", return_value=""),
        ):
            self.app._open_settings()
            self.root.update()
            buttons = [
                widget for widget in self._walk(self.app.workspace.editor)
                if isinstance(widget, tk.Button)
            ]
            labels = {str(widget.cget("text")): widget for widget in buttons}
            self.assertIn("Gold (default)", labels)
            self.assertIn("Choose custom accent", labels)
            self.assertIn("Export report", labels)
            from gui import theme

            for preset_name in theme.PRESETS:
                self.assertIn(preset_name, labels)
                labels[preset_name].invoke()
            labels["Choose custom accent"].invoke()
            labels["Export report"].invoke()
            self.assertEqual(set_accent.call_count, len(theme.PRESETS))
            self.assertEqual(
                [call.args[0] for call in set_accent.call_args_list],
                list(theme.PRESETS.values()),
            )

    def test_help_center_explains_kali_terminal_execution(self):
        self.app._open_help_center()
        self.root.update()
        labels = [
            widget.cget("text")
            for widget in self._walk(self.app.workspace.editor)
            if isinstance(widget, tk.Label)
        ]
        self.assertTrue(any("Open the Kali terminal" in str(value) for value in labels))
        self.assertTrue(any("OPOSITE does not execute scans" in str(value) for value in labels))

    def test_agent_run_all_button_completes_local_diagnostics(self):
        self.app._open_agent_center()
        self.root.update()
        run_button = next(
            widget for widget in self._walk(self.app.workspace.editor)
            if isinstance(widget, tk.Button) and widget.cget("text") == "Run all local checks"
        )
        self.assertTrue(run_button.cget("command"))
        run_button.invoke()
        self.assertTrue(self._pump_until(lambda: str(run_button.cget("state")) == "normal", timeout=12))
        statuses = self.app.agent_center.agent_status()
        self.assertTrue(any(item["succeeded"] for item in statuses))

    def test_tool_catalogue_embeds_the_kali_table_inside_the_workspace(self):
        self.app._open_tools_panel()
        panel = self.app._tools_panel
        catalogue = panel.catalogue
        self.root.update()
        self.assertTrue(catalogue.embedded)
        self.assertIs(catalogue.win, panel)
        self.assertTrue(catalogue.table.winfo_exists())
        self.assertGreater(catalogue.table.winfo_width(), 0)
        self.assertEqual(
            catalogue.table.cget("columns"),
            ("tier", "category", "status", "description"),
        )


    def test_catalogue_auto_syncs_and_reports_setup_blockers_without_fake_tools(self):
        from gui.kali_catalog_window import KaliCatalogWindow

        setup = mock.Mock()
        with mock.patch.object(KaliCatalogWindow, "_auto_sync_if_ready", lambda _self: None):
            catalogue = KaliCatalogWindow(self.root, embedded=True, on_setup=setup)

        catalogue._sync_error = "Kali Linux is not installed: WSL is available, but Kali is missing."
        catalogue._render()
        self.root.update()
        self.assertEqual(catalogue.empty_title.cget("text"), "KALI SETUP REQUIRED")
        self.assertIn("Kali Linux is not installed", catalogue.empty_message.cget("text"))
        self.assertEqual(catalogue.count_var.get(), "0 shown · 0 discovered")
        catalogue.setup_button.invoke()
        setup.assert_called_once_with()

    def test_workspace_section_subtitle_wraps_to_available_width(self):
        workspace = self.app.workspace
        workspace.show_section(
            "Authorized scope",
            "Keep a record of systems you own or have permission to assess. " * 5,
        )
        self.root.update()
        heading = workspace.editor.winfo_children()[0].winfo_children()[0]
        subtitle = heading.winfo_children()[-1]
        self.assertGreater(subtitle.winfo_width(), 0)
        self.assertLessEqual(
            int(subtitle.cget("wraplength")),
            heading.winfo_width() + 2,
        )

    def test_tool_catalogue_empty_state_and_columns_fit_minimum_window(self):
        self.root.geometry("820x520+30+30")
        self.root.update()
        from gui.kali_catalog_window import KaliCatalogWindow
        with mock.patch.object(KaliCatalogWindow, "_auto_sync_if_ready", lambda _self: None):
            self.app._open_tools_panel()
        catalogue = self.app._tools_panel.catalogue
        self.root.update()

        with mock.patch(
            "gui.kali_catalog_window.inspect_environment",
            return_value=SimpleNamespace(
                kali_installed=False, kali_wsl_version=None,
                summary="Kali Linux is not installed",
                detail="WSL is available, but the Kali distribution is missing.",
            ),
        ):
            catalogue._auto_sync_if_ready()
            self.assertTrue(self._pump_until(
                lambda: catalogue.empty_title.cget("text") == "KALI SETUP REQUIRED",
                timeout=8,
            ))
        self.assertTrue(catalogue.empty_state.winfo_ismapped())
        self.assertIn("Open Kali Linux Setup", catalogue.empty_message.cget("text"))
        self.assertTrue(catalogue.setup_button.cget("command"))

        for geometry in ("820x520+30+30", "1100x760+30+30"):
            with self.subTest(geometry=geometry):
                self.root.geometry(geometry)
                self.root.update()
                column_widths = [
                    int(catalogue.table.column(column, "width"))
                    for column in ("#0", "tier", "category", "status", "description")
                ]
                self.assertLessEqual(
                    sum(column_widths),
                    catalogue.table.winfo_width() + 2,
                    "Catalogue columns must fit without horizontal clipping.",
                )
                if geometry.startswith("820x"):
                    self.assertEqual(
                        int(catalogue.table.column("category", "width")), 0,
                        "Category should collapse in compact mode so descriptions remain visible.",
                    )
                    self.assertGreaterEqual(
                        int(catalogue.table.column("description", "width")), 140,
                    )
                else:
                    self.assertGreater(int(catalogue.table.column("category", "width")), 0)

                header_copy = catalogue.header_copy
                header_actions = catalogue.header_actions
                if catalogue._header_stacked:
                    self.assertGreaterEqual(
                        header_actions.winfo_rooty(),
                        header_copy.winfo_rooty() + header_copy.winfo_height() - 1,
                        "Header actions must move below the title instead of overlapping it.",
                    )
                else:
                    self.assertGreaterEqual(
                        header_actions.winfo_rootx(),
                        header_copy.winfo_rootx() + header_copy.winfo_width() - 1,
                        "Header actions must remain separate from the title and subtitle.",
                    )

    def test_tool_catalogue_header_and_package_actions_are_wired_without_running_them(self):
        self.app._open_tools_panel()
        panel = self.app._tools_panel
        buttons = {
            widget.cget("text"): widget
            for widget in self._walk(panel)
            if isinstance(widget, tk.Button)
        }
        for label in (
            "Sync catalogue",
            "Update package lists",
            "Open Kali terminal",
            "Select visible",
            "Download selected",
            "Install / update selected",
        ):
            with self.subTest(label=label):
                self.assertIn(label, buttons)
                self.assertTrue(buttons[label].cget("command"))

    def test_status_footer_reflects_active_target_and_guardian_state(self):
        workspace = self.app.workspace
        with mock.patch(
            "gui.oposite_gui.guardian.load_scope",
            return_value=["owned.example"],
        ):
            self.app._set_active_target("owned.example")
        self.root.update()
        self.assertEqual(self.app._active_target_status_var.get(), "ACTIVE TARGET: owned.example")
        self.assertTrue(workspace.status_bar.winfo_viewable())
        footer_text = [
            widget.cget("text")
            for widget in self._walk(workspace.status_bar)
            if isinstance(widget, tk.Label) and widget.cget("text")
        ]
        self.assertIn("AUTHORIZED USE ONLY", footer_text)
        self.assertIn("LOCAL  •  WINDOWS", footer_text)

    def test_tool_manager_cards_and_footer_fit_without_ide_panels(self):
        self.root.update()
        workspace = self.app.workspace
        self.assertTrue(workspace.status_bar.winfo_ismapped())
        self.assertGreater(workspace.status_bar.winfo_height(), 0)
        self.assertFalse(workspace.explorer_empty.winfo_ismapped())
        actions = workspace.welcome_actions
        self.root.update()
        action_bottom = actions.winfo_rooty() + actions.winfo_height()
        workspace_bottom = self.root.winfo_rooty() + self.root.winfo_height()
        self.assertLessEqual(
            action_bottom, workspace_bottom,
            "Welcome actions must remain visible in the manager workspace.",
        )
        self.assertFalse(hasattr(self.app, "entry"))

    def test_kali_catalogue_package_action_controls_are_available_without_execution(self):
        self.app._open_tools_panel()
        panel = self.app._tools_panel
        buttons = {
            widget.cget("text"): widget
            for widget in self._walk(panel)
            if isinstance(widget, tk.Button)
        }
        for label in (
            "Select visible",
            "Download selected",
            "Install / update selected",
        ):
            with self.subTest(label=label):
                self.assertIn(label, buttons)
                self.assertTrue(buttons[label].cget("command"))
        self.assertEqual(panel.catalogue.table.get_children(), ())

    def test_manual_update_fallback_opens_official_download_page(self):
        from gui import oposite_gui

        with (
            mock.patch.object(oposite_gui.sys, "frozen", False, create=True),
            mock.patch("gui.oposite_gui.webbrowser.open") as open_url,
        ):
            self.app._show_update_available("v1.999")
            self.root.update()
            self.assertIn("GET UPDATE", self.app._update_btn.cget("text"))
            self.app._update_btn.invoke()
            self.root.update()
            win = self.app._update_dialog
            self.assertTrue(win.winfo_exists())
            win._action_button.invoke()
            open_url.assert_called_once()
            self.assertEqual(open_url.call_args.args[0], oposite_gui._DOWNLOAD_PAGE)
            self.assertTrue(open_url.call_args.args[0].startswith("https://"))
            win._close_button.invoke()
            self.root.update()
            self.assertFalse(win.winfo_exists())

    def test_verified_update_can_be_handed_to_the_restart_installer(self):
        from gui import oposite_gui

        with mock.patch.object(oposite_gui.sys, "frozen", True, create=True):
            self.app._open_update_center(
                "v1.999",
                "https://github.com/zyronclipstudio-blip/OPOSITE/releases/download/v1.999/OPOSITE-Setup.exe",
                "sha256:" + "a" * 64,
                True,
            )
            self.root.update()
            win = self.app._update_dialog
            with tempfile.TemporaryDirectory() as directory:
                script = Path(directory, "apply-update.ps1")
                script.write_text("Write-Output 'test handoff'", encoding="utf-8")
                pending = {
                    "workspace": directory,
                    "installer": str(Path(directory, "OPOSITE-Setup.exe")),
                    "script": str(script),
                    "version": "v1.999",
                }
                self.app._update_prepared(win, pending)
                self.root.update()
                self.assertEqual(
                    win._action_button.cget("text"),
                    "Install and restart OPOSITE",
                )
                self.assertEqual(
                    win._progress_caption.cget("text"),
                    "PACKAGE DOWNLOADED AND VERIFIED",
                )
                with (
                    mock.patch("gui.oposite_gui.subprocess.Popen") as spawn,
                    mock.patch.object(self.root, "after", return_value="scheduled") as schedule,
                ):
                    win._action_button.invoke()
                    spawn.assert_called_once()
                    schedule.assert_called_once_with(1100, self.root.destroy)
                self.assertEqual(win._action_button.cget("text"), "Restarting OPOSITE...")
                self.assertEqual(
                    win._progress_caption.cget("text"),
                    "HANDING OFF TO WINDOWS INSTALLER",
                )
                win.destroy()
                self.app._update_dialog = None

    def test_update_header_opens_the_branded_update_center(self):
        from gui import oposite_gui

        with mock.patch.object(oposite_gui.sys, "frozen", True, create=True):
            self.app._show_update_available(
                "v1.999",
                "https://github.com/zyronclipstudio-blip/OPOSITE/releases/download/v1.999/OPOSITE-Setup.exe",
                "sha256:" + "a" * 64,
            )
            self.root.update()
            update_button = self.app._update_btn
            self.assertIn("UPDATE READY", update_button.cget("text"))
            update_button.invoke()
            self.root.update()
            win = self.app._update_dialog
            self.assertTrue(win.winfo_exists())
            self.assertEqual(win.title(), "OPOSITE Update Center")
            self.assertEqual(len(win._step_labels), 4)
            self.assertTrue(win._action_button.cget("command"))
            self.assertTrue(win._close_button.cget("command"))
            win._close_button.invoke()
            self.root.update()
            self.assertFalse(win.winfo_exists())

            update_button.invoke()
            self.root.update()
            win = self.app._update_dialog
            with mock.patch("gui.oposite_gui.threading.Thread") as worker:
                win._action_button.invoke()
                worker.assert_called_once()
            self.assertEqual(
                win._action_button.cget("text"),
                "Downloading installer...",
            )
            win.destroy()
            self.app._update_dialog = None


if __name__ == "__main__":
    unittest.main()
