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
        self.assertEqual(len(canvases), 7)

        expected = (
            "Welcome",
            "Run history",
            "Tools catalogue",
            "Agent command center",
            "Authorized scope",
            "wizard",
            "Settings",
        )
        for canvas, destination in zip(canvases, expected):
            with self.subTest(destination=destination):
                canvas.event_generate("<Button-1>", x=22, y=22)
                self.root.update()
                if destination == "wizard":
                    wizard = self.app._wizard_win
                    self.assertTrue(wizard.winfo_exists())
                    self.assertEqual(wizard.title(), "OPOSITE - not sure where to start?")
                    wizard.destroy()
                    self.root.update()
                else:
                    self.assertEqual(workspace.active_section, destination)

        dashboard = next(
            widget for widget in self._walk(self.app._header_actions)
            if isinstance(widget, tk.Button) and widget.cget("text") == "Dashboard"
        )
        self.assertTrue(dashboard.cget("command"))
        dashboard.invoke()
        self.root.update()
        self.assertEqual(workspace.active_section, "Security dashboard")

    def test_welcome_quick_actions_are_connected(self):
        with (
            tempfile.TemporaryDirectory() as directory,
            mock.patch("gui.workspace.filedialog.askdirectory", return_value=directory),
            mock.patch("gui.oposite_gui.guardian.load_scope", return_value=[]),
        ):
            buttons = {
                widget.cget("text").replace("  ›", ""): widget
                for widget in self._walk(self.app.workspace.editor)
                if isinstance(widget, tk.Button)
            }
            for label in ("Open Project Folder", "Browse Tools", "Authorize Target", "Guided Audit"):
                self.assertIn(label, buttons)
                self.assertTrue(buttons[label].cget("command"))

            buttons["Open Project Folder"].invoke()
            self.root.update()
            self.assertEqual(self.app.workspace.current_path, Path(directory).resolve())

            buttons["Browse Tools"].invoke()
            self.root.update()
            self.assertEqual(self.app.workspace.active_section, "Tools catalogue")
            self.app.workspace._show_welcome()
            self.root.update()
            buttons = {
                widget.cget("text").replace("  ›", ""): widget
                for widget in self._walk(self.app.workspace.editor)
                if isinstance(widget, tk.Button)
            }

            buttons["Authorize Target"].invoke()
            self.root.update()
            self.assertEqual(self.app.workspace.active_section, "Authorized scope")
            self.app.workspace._show_welcome()
            self.root.update()
            guided_button = next(
                widget for widget in self._walk(self.app.workspace.editor)
                if isinstance(widget, tk.Button)
                and widget.cget("text") == "Guided Audit  ›"
            )
            guided_button.invoke()
            self.root.update()
            wizard = self.app._wizard_win
            self.assertTrue(wizard.winfo_exists())
            wizard.destroy()
            self.root.update()

            self.assertTrue(self.app.entry.bind("<Return>"))
            self.assertTrue(self.app.entry.bind("<Control-l>"))

    def test_dashboard_empty_state_action_opens_scope_manager(self):
        with mock.patch("gui.oposite_gui.guardian.load_scope", return_value=[]):
            self.app._open_dashboard()
            self.root.update()
            button = next(
                widget for widget in self._walk(self.app.workspace.editor)
                if isinstance(widget, tk.Button)
                and widget.cget("text") == "Manage authorized scope"
            )
            self.assertTrue(button.cget("command"))
            button.invoke()
            self.root.update()
            self.assertEqual(self.app.workspace.active_section, "Authorized scope")

    def test_project_folder_action_loads_a_real_local_fixture(self):
        with tempfile.TemporaryDirectory() as directory:
            Path(directory, "README.txt").write_text("local fixture", encoding="utf-8")
            button = next(
                widget for widget in self._walk(self.app.workspace.sidebar)
                if isinstance(widget, tk.Button)
                and "Open Project Folder" in widget.cget("text")
            )
            with mock.patch("gui.workspace.filedialog.askdirectory", return_value=directory):
                button.invoke()
                self.root.update()
                more_button = next(
                    widget for widget in self._walk(self.app.workspace.sidebar)
                    if isinstance(widget, tk.Button) and widget.cget("text") == "…"
                )
                more_button.invoke()
                self.root.update()
            self.assertEqual(self.app.workspace.current_path, Path(directory).resolve())
            self.assertTrue(self.app.workspace.tree.get_children())
            self.assertFalse(
                self.app.workspace.explorer_empty.winfo_ismapped(),
                "The empty explorer card should disappear after opening a folder.",
            )
            root_item = str(Path(directory).resolve())
            readme_item = next(
                item for item in self.app.workspace.tree.get_children(root_item)
                if self.app.workspace.tree.item(item, "text") == "README.txt"
            )
            self.app.workspace.tree.selection_set(readme_item)
            self.app.workspace.tree.event_generate("<<TreeviewSelect>>")
            self.root.update()
            self.assertEqual(
                self.app.workspace._active_file,
                str(Path(directory, "README.txt").resolve()),
            )
            close_tab = next(
                widget for widget in self._walk(self.app.workspace.tab_strip)
                if isinstance(widget, tk.Button) and widget.cget("text") == "×"
            )
            close_tab.invoke()
            self.root.update()
            self.assertIsNone(self.app.workspace._active_file)

    def test_scope_add_remove_and_schedule_controls_are_wired(self):
        state = ["owned.example"]
        with (
            mock.patch("gui.oposite_gui.guardian.load_scope", side_effect=lambda: list(state)),
            mock.patch("gui.oposite_gui.guardian.add_to_scope", side_effect=lambda value: state.append(value)),
            mock.patch("gui.oposite_gui.guardian.remove_from_scope", side_effect=lambda value: state.remove(value)),
            mock.patch("gui.oposite_gui.messagebox.askyesno", return_value=True) as confirm,
            mock.patch("gui.oposite_gui.messagebox.showinfo") as show_info,
        ):
            self.app._open_scope_manager()
            self.root.update()
            page = self.app.workspace.editor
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

            listbox.selection_set(0)
            self.assertTrue(buttons["Schedule weekly recheck"].cget("command"))
            buttons["Schedule weekly recheck"].invoke()
            show_info.assert_called()

        from gui import oposite_gui
        with (
            mock.patch("gui.oposite_gui.guardian.load_scope", return_value=["owned.example"]),
            mock.patch("gui.oposite_gui.platform.system", return_value="Windows"),
            mock.patch.object(oposite_gui.sys, "frozen", True, create=True),
            mock.patch.object(oposite_gui.sys, "executable", r"C:\OPOSITE\OPOSITE.exe"),
            mock.patch("gui.oposite_gui.subprocess.run") as create_task,
            mock.patch("gui.oposite_gui.messagebox.showinfo"),
        ):
            self.app._open_scope_manager()
            self.root.update()
            page = self.app.workspace.editor
            listbox = next(widget for widget in self._walk(page) if isinstance(widget, tk.Listbox))
            schedule = next(
                widget for widget in self._walk(page)
                if isinstance(widget, tk.Button)
                and widget.cget("text") == "Schedule weekly recheck"
            )
            listbox.selection_set(0)
            schedule.invoke()
            create_task.assert_called_once()
            command = create_task.call_args.args[0]
            self.assertEqual(command[:4], ["schtasks", "/create", "/f", "/sc"])
            self.assertIn("weekly", command)
            self.assertIn(r"C:\OPOSITE\OPOSITE.exe", command[-1])
            self.assertTrue(create_task.call_args.kwargs["check"])
            self.assertTrue(create_task.call_args.kwargs["capture_output"])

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

    def test_dashboard_shows_authorized_target_health_cards(self):
        health = SimpleNamespace(
            score=82, grade="A", scans_run=2, total_findings=1, note="Saved scan data",
        )
        with (
            mock.patch("gui.oposite_gui.guardian.load_scope", return_value=["owned.example"]),
            mock.patch("gui.oposite_gui.compute_for_target", return_value=health),
        ):
            self.app._open_dashboard()
            self.root.update()
            labels = [
                widget.cget("text")
                for widget in self._walk(self.app.workspace.editor)
                if isinstance(widget, tk.Label)
            ]
            self.assertIn("AUTHORIZED TARGETS", labels)
            self.assertTrue(any("82/100" in str(value) for value in labels))
            self.assertTrue(any("owned.example" == str(value) for value in labels))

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

    def test_guided_audit_validates_empty_target_without_running_any_scan(self):
        self.app._open_audit_wizard()
        self.root.update()
        wizard = self.app._wizard_win
        plan = next(
            widget for widget in self._walk(wizard)
            if isinstance(widget, tk.Button) and widget.cget("text") == "Show me the plan"
        )
        plan.invoke()
        self.root.update()
        self.assertTrue(any(
            isinstance(widget, tk.Label)
            and "Enter a domain or URL first" in widget.cget("text")
            for widget in self._walk(wizard)
        ))
        wizard.destroy()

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

    def test_tool_catalogue_rows_fit_viewport_without_clipping_actions(self):
        self.app._open_tools_panel()
        panel = self.app._tools_panel
        from engine import registry

        expected = set(registry.list_registered())
        self.assertTrue(
            self._pump_until(lambda: set(panel._rows) == expected, timeout=10),
            "Tool rows did not finish rendering.",
        )
        self.root.update()
        viewport_width = panel._catalogue_canvas.winfo_width()
        self.assertGreater(viewport_width, 0)
        self.assertEqual(
            panel.list_frame.winfo_width(),
            viewport_width,
            "The embedded catalogue must resize with the viewport.",
        )
        for tool_key, row in panel._rows.items():
            with self.subTest(tool=tool_key):
                right_edge = row["frame"].winfo_rootx() + row["frame"].winfo_width()
                self.assertGreater(
                    int(row["name_label"].cget("wraplength")),
                    0,
                    "Tool names must wrap instead of being cut off.",
                )
                for button in row["actions"].winfo_children():
                    if isinstance(button, tk.Button) and button.winfo_ismapped():
                        button_right = button.winfo_rootx() + button.winfo_width()
                        self.assertLessEqual(button_right, right_edge + 1)

    def test_tool_catalogue_header_buttons_are_wired(self):
        self.app._open_tools_panel()
        panel = self.app._tools_panel
        glossary = next(
            widget for widget in self._walk(panel)
            if isinstance(widget, tk.Button) and widget.cget("text") == "Glossary"
        )
        explain = next(
            widget for widget in self._walk(panel)
            if isinstance(widget, tk.Checkbutton) and widget.cget("text") == "Explain more"
        )
        self.assertTrue(glossary.cget("command"))
        with mock.patch("gui.tools_panel.theme.set_beginner_mode") as set_mode:
            initial = panel._beginner_var.get()
            explain.invoke()
            self.assertEqual(panel._beginner_var.get(), not initial)
            set_mode.assert_called_once_with(not initial)
        glossary.invoke()
        self.root.update()
        glossary_window = next(
            window for window in self._top_levels()
            if "glossary" in window.title().casefold()
        )
        back = next(
            widget for widget in self._walk(glossary_window)
            if isinstance(widget, tk.Button) and widget.cget("text") == "←"
        )
        back.invoke()
        self.root.update()
        self.assertFalse(glossary_window.winfo_exists())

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
        self.assertIn("GUARDIAN GATE ON", footer_text)
        self.assertIn("LOCAL  •  WINDOWS", footer_text)

    def test_welcome_cards_and_footer_fit_above_terminal(self):
        self.root.update()
        workspace = self.app.workspace
        self.assertTrue(workspace.status_bar.winfo_ismapped())
        self.assertGreater(workspace.status_bar.winfo_height(), 0)
        self.assertTrue(workspace.explorer_empty.winfo_ismapped())
        actions = workspace.welcome_actions
        terminal = self.app._workspace_terminal
        self.root.update()
        action_bottom = actions.winfo_rooty() + actions.winfo_height()
        terminal_top = terminal.winfo_rooty()
        self.assertLessEqual(
            action_bottom, terminal_top,
            "Welcome actions must remain entirely visible above the terminal.",
        )

    def test_every_tool_row_opens_help_and_run_review_dialogs(self):
        from engine import registry
        from gui import theme

        self.app._open_tools_panel()
        panel = self.app._tools_panel
        expected_tools = set(registry.list_registered())
        self.assertTrue(
            self._pump_until(lambda: set(panel._rows) == expected_tools, timeout=10),
            "The active catalogue did not finish rendering.",
        )
        unlocked = set(theme.get_unlocked_tiers())

        # Exercise every Download control without installing a package.
        # The callback is mocked so this verifies wiring, not the installer.
        with mock.patch.object(panel, "_install") as install_callback:
            for row in panel._rows.values():
                row["install_btn"].invoke()
        self.assertEqual(
            install_callback.call_count, len(expected_tools),
            "Every tool Download button should route through the install handler.",
        )

        for tool_key, row in panel._rows.items():
            with self.subTest(tool=tool_key):
                self.assertTrue(row["run_btn"].cget("command"), "Run button has no action.")
                self.assertTrue(row["install_btn"].cget("command"), "Download button has no action.")
                help_button = next(
                    widget for widget in row["actions"].winfo_children()
                    if isinstance(widget, tk.Button) and widget.cget("text") == "Help"
                )
                self.assertTrue(help_button.cget("command"), "Help button has no action.")

                if (
                    registry.tier_for(tool_key) in unlocked
                    and str(row["run_btn"].cget("state")) != "disabled"
                ):
                    row["run_btn"].invoke()
                    self.root.update()
                    run_dialog = next(
                        (
                            window for window in self._top_levels()
                            if window.title().startswith(f"Run - ")
                        ),
                        None,
                    )
                    self.assertIsNotNone(run_dialog, "Run did not open its review dialog.")
                    if tool_key == "nmap":
                        target_entry = next(
                            widget for widget in self._walk(run_dialog)
                            if isinstance(widget, tk.Entry)
                        )
                        target_entry.delete(0, tk.END)
                        status_label = next(
                            widget for widget in self._walk(run_dialog)
                            if isinstance(widget, tk.Label) and widget.cget("textvariable")
                        )
                        status_variable = status_label.cget("textvariable")
                        run_button = next(
                            widget for widget in self._walk(run_dialog)
                            if isinstance(widget, tk.Button) and widget.cget("text") == "Run"
                        )
                        run_button.invoke()
                        self.root.update()
                        self.assertEqual(
                            self.root.getvar(status_variable),
                            "Enter a target first.",
                            "An empty target must stop before a scan can start.",
                        )
                    back_button = next(
                        widget for widget in self._walk(run_dialog)
                        if isinstance(widget, tk.Button) and widget.cget("text") == "←"
                    )
                    back_button.invoke()
                    self.root.update()
                    self.assertFalse(run_dialog.winfo_exists())

                help_button.invoke()
                self.root.update()
                help_dialog = next(
                    (
                        window for window in self._top_levels()
                        if window.title().startswith("How it works - ")
                    ),
                    None,
                )
                self.assertIsNotNone(help_dialog, "Help did not open its explanation dialog.")
                copy_buttons = [
                    widget for widget in self._walk(help_dialog)
                    if isinstance(widget, tk.Button)
                    and widget.cget("text") in {"Copy", "Copy example"}
                ]
                self.assertTrue(copy_buttons, "Every tool help page needs a copyable example.")
                with (
                    mock.patch.object(help_dialog, "clipboard_clear") as clipboard_clear,
                    mock.patch.object(help_dialog, "clipboard_append") as clipboard_append,
                ):
                    for copy_button in copy_buttons:
                        copy_button.invoke()
                    self.assertEqual(clipboard_clear.call_count, len(copy_buttons))
                    self.assertEqual(clipboard_append.call_count, len(copy_buttons))
                got_it = next(
                    widget for widget in self._walk(help_dialog)
                    if isinstance(widget, tk.Button) and widget.cget("text") == "Got it"
                )
                got_it.invoke()
                self.root.update()
                self.assertFalse(help_dialog.winfo_exists())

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
