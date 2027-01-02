"""Compact Kali package catalogue window for the Windows desktop app.

Package operations run in a visible WSL console so sudo can request the
user's Linux password. OPOSITE never hides or supplies that credential.
"""
from __future__ import annotations

import json
import subprocess
import threading
import tkinter as tk
from datetime import datetime, timezone
from pathlib import Path
from tkinter import messagebox, ttk

from engine.kali_catalog import KaliCatalogError, KaliPackageCatalog, KaliTool
from engine.tool_guides import build_tool_guide
from engine.kali_environment import inspect_environment
from gui import theme


class KaliCatalogWindow:
    def __init__(self, master, *, embedded: bool = False, on_setup=None):
        self.embedded = embedded
        self.on_setup = on_setup
        self._sync_error = None
        self.win = master if embedded else tk.Toplevel(master)
        if not embedded:
            self.win.title("OPOSITE — Kali tool catalogue")
            self.win.geometry("1040x680")
            self.win.minsize(780, 500)
        self.win.configure(bg=theme.BG)
        self.catalog = KaliPackageCatalog()
        self.tools: dict[str, KaliTool] = {}
        self.installed: set[str] = set()
        self.verification_results: dict[str, dict] = {}
        self._busy = False
        self._build()
        self._set_status("Checking whether local Kali is ready…")
        self._render()
        self.empty_message.configure(
            text="Checking for your local Kali Linux environment. If it is ready, OPOSITE will sync the catalogue automatically."
        )
        self.win.after(120, self._auto_sync_if_ready)

    def _build(self):
        theme.configure_widget_styles(self.win)
        style = ttk.Style(self.win)
        style.configure(
            "Kali.Treeview", background=theme.CARD, fieldbackground=theme.CARD,
            foreground=theme.FG, borderwidth=0, rowheight=28,
            font=theme.UI_FONT_SMALL,
        )
        style.configure(
            "Kali.Treeview.Heading", background=theme.CARD_ALT,
            foreground=theme.GOLD_SOFT, relief="flat",
            font=("Segoe UI", 8, "bold"),
        )
        style.map(
            "Kali.Treeview",
            background=[("selected", theme.CARD_HIGHLIGHT)],
            foreground=[("selected", theme.FG)],
        )

        shell = tk.Frame(
            self.win, bg=theme.BG,
            padx=14, pady=12,
        )
        shell.pack(fill=tk.BOTH, expand=True)

        header = theme.RoundedFrame(
            shell, bg=theme.BG, fill=theme.CARD,
            outline=theme.CARD_BORDER, radius=theme.RADIUS_CARD,
            padx=12, pady=9,
        )
        header.pack(fill=tk.X)
        self.header = header
        self.header_copy = tk.Frame(header, bg=theme.CARD)
        self.header_copy.pack(side=tk.LEFT, fill=tk.X, expand=True)
        tk.Label(
            self.header_copy, text="KALI TOOL CATALOGUE", bg=theme.CARD,
            fg=theme.GOLD_SOFT, font=("Segoe UI", 9, "bold"),
        ).pack(side=tk.LEFT)
        self.header_subtitle = tk.Label(
            self.header_copy, text="Official Kali package groups · WSL2",
            bg=theme.CARD, fg=theme.MUTED, font=("Segoe UI", 8),
        )
        self.header_subtitle.pack(side=tk.LEFT, padx=(12, 0))
        self.header_actions = tk.Frame(header, bg=theme.CARD)
        self.header_actions.pack(side=tk.RIGHT)
        self.sync_button = self._button(self.header_actions, "Sync catalogue", self._sync)
        self.sync_button.pack(side=tk.RIGHT)
        self.update_lists_button = self._button(
            self.header_actions, "Update package lists", self._refresh_indexes,
        )
        self.update_lists_button.pack(side=tk.RIGHT, padx=(0, 6))
        self.open_terminal_button = self._button(
            self.header_actions, "Open Kali terminal", self._open_kali_terminal,
        )
        self.open_terminal_button.pack(side=tk.RIGHT, padx=(0, 6))
        self._header_stacked = None
        header.bind("<Configure>", self._fit_header, add="+")

        search_row = tk.Frame(shell, bg=theme.BG)
        search_row.pack(fill=tk.X, pady=(9, 7))
        self.search_var = tk.StringVar()
        search = tk.Entry(
            search_row, textvariable=self.search_var,
            bg=theme.CARD, fg=theme.FG, insertbackground=theme.FG,
            relief=tk.FLAT, highlightthickness=1,
            highlightbackground=theme.CARD_BORDER,
            font=("Segoe UI", 9),
        )
        search.pack(side=tk.LEFT, fill=tk.X, expand=True, ipady=5)
        search.insert(0, "")
        self.search_var.trace_add("write", lambda *_: self._render())
        self.tier_var = tk.StringVar(value="All tiers")
        tier = ttk.Combobox(
            search_row, textvariable=self.tier_var, state="readonly",
            values=("All tiers", "Standard", "Pro", "Pro Max"),
            width=12, font=("Segoe UI", 9),
        )
        tier.pack(side=tk.LEFT, padx=(8, 0))
        tier.bind("<<ComboboxSelected>>", lambda _event: self._render())

        actions = tk.Frame(shell, bg=theme.BG)
        actions.pack(fill=tk.X, pady=(0, 7))
        self._button(actions, "Select visible", self._select_visible).pack(side=tk.LEFT)
        self._button(actions, "Download selected", self._download_selected).pack(side=tk.LEFT, padx=(6, 0))
        self._button(actions, "Install / update selected", self._install_selected, primary=True).pack(side=tk.LEFT, padx=(6, 0))
        self._button(actions, "Verify selected", self._verify_selected).pack(side=tk.LEFT, padx=(6, 0))

        table_card = theme.RoundedFrame(
            shell, bg=theme.BG, fill=theme.CARD,
            outline=theme.CARD_BORDER, radius=theme.RADIUS_CARD,
            padx=5, pady=5,
        )
        table_card.pack(fill=tk.BOTH, expand=True)
        columns = ("tier", "category", "status", "description")
        self.table = ttk.Treeview(
            table_card, columns=columns, show="tree headings",
            selectmode="extended", style="Kali.Treeview",
        )
        self.table.heading("#0", text="PACKAGE")
        self.table.heading("tier", text="TIER")
        self.table.heading("category", text="CATEGORY")
        self.table.heading("status", text="STATUS")
        self.table.heading("description", text="DESCRIPTION")
        self.table.column("#0", width=125, minwidth=115, stretch=False)
        self.table.column("tier", width=65, minwidth=60, stretch=False, anchor="center")
        self.table.column("category", width=0, minwidth=0, stretch=False)
        self.table.column("status", width=75, minwidth=65, stretch=False, anchor="center")
        self.table.column("description", width=130, minwidth=120, stretch=False)
        scroll = ttk.Scrollbar(table_card, orient="vertical", command=self.table.yview)
        self.table.configure(yscrollcommand=scroll.set)
        self.table.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        scroll.pack(side=tk.RIGHT, fill=tk.Y)
        self.table.bind("<Double-1>", self._show_details)
        self.table.bind("<Configure>", self._fit_columns, add="+")

        self.empty_state = theme.RoundedFrame(
            table_card, bg=theme.CARD, fill=theme.CARD_ALT,
            outline=theme.CARD_BORDER, radius=theme.RADIUS_CONTROL,
            padx=16, pady=12,
        )
        self.empty_title = tk.Label(
            self.empty_state, text="CATALOGUE NOT SYNCED",
            bg=theme.CARD_ALT, fg=theme.GOLD_SOFT,
            font=("Segoe UI", 9, "bold"),
        )
        self.empty_title.pack(anchor="center")
        self.empty_message = tk.Label(
            self.empty_state,
            text="Connect Kali Linux, then choose Sync catalogue to load the official package list.",
            bg=theme.CARD_ALT, fg=theme.MUTED,
            font=("Segoe UI", 9), justify=tk.CENTER,
            wraplength=330,
        )
        self.empty_message.pack(anchor="center", pady=(5, 0))
        if self.on_setup is not None:
            self.setup_button = self._button(
                self.empty_state, "Open Kali Linux Setup", self.on_setup,
                primary=True,
            )
            self.setup_button.pack(anchor="center", pady=(10, 0))

        footer = theme.RoundedFrame(
            shell, bg=theme.BG, fill=theme.CARD,
            outline=theme.CARD_BORDER, radius=theme.RADIUS_CARD,
            padx=10, pady=7,
        )
        footer.pack(fill=tk.X, pady=(8, 0))
        self.status_var = tk.StringVar()
        tk.Label(
            footer, textvariable=self.status_var, bg=theme.CARD,
            fg=theme.MUTED, font=("Segoe UI", 8), anchor="w",
        ).pack(side=tk.LEFT, fill=tk.X, expand=True)
        self.count_var = tk.StringVar(value="0 tools")
        tk.Label(
            footer, textvariable=self.count_var, bg=theme.CARD,
            fg=theme.GOLD_SOFT, font=("Segoe UI", 8, "bold"),
        ).pack(side=tk.RIGHT)

    def _fit_header(self, _event=None):
        """Stack catalogue actions when a narrow window cannot fit one row."""
        available = self.header.winfo_width() - 24
        if available <= 0:
            return
        required = (
            self.header_copy.winfo_reqwidth()
            + self.header_actions.winfo_reqwidth()
            + 12
        )
        stacked = available < required
        if stacked == self._header_stacked:
            return

        if stacked:
            self.header_copy.pack_configure(
                side=tk.TOP, anchor="w", fill=tk.X, expand=False,
            )
            self.header_actions.pack_configure(
                side=tk.TOP, anchor="e", fill=tk.X, pady=(7, 0),
            )
        else:
            self.header_copy.pack_configure(
                side=tk.LEFT, anchor="w", fill=tk.X, expand=True,
            )
            self.header_actions.pack_configure(
                side=tk.RIGHT, anchor="e", fill=tk.NONE, pady=0,
            )
        self._header_stacked = stacked

    def _fit_columns(self, _event=None):
        """Keep useful catalogue columns visible at compact and wide sizes."""
        available = self.table.winfo_width() - 4
        if available <= 0:
            return

        if available < 500:
            # Category is also shown in each tool's details panel. Hide it in
            # compact mode so Description remains readable without scrolling.
            package_width = max(112, min(170, int(available * 0.28)))
            tier_width = max(58, min(78, int(available * 0.14)))
            category_width = 0
            status_width = max(66, min(84, int(available * 0.16)))
            description_width = max(
                140, available - package_width - tier_width - status_width,
            )
        else:
            package_width = max(115, min(190, int(available * 0.25)))
            tier_width = max(60, min(84, int(available * 0.13)))
            category_width = max(90, min(160, int(available * 0.21)))
            status_width = max(65, min(96, int(available * 0.15)))
            description_width = max(
                120,
                available - package_width - tier_width - category_width - status_width,
            )

        self.table.column("#0", width=package_width)
        self.table.column("tier", width=tier_width)
        self.table.column("category", width=category_width)
        self.table.column("status", width=status_width)
        self.table.column("description", width=description_width)

    def _button(self, parent, label, command, primary=False):
        return tk.Button(
            parent, text=label, command=command,
            bg=theme.get_accent() if primary else theme.CARD_ALT,
            fg="#17140b" if primary else theme.FG,
            activebackground=theme.GOLD_SOFT if primary else theme.CARD_HIGHLIGHT,
            activeforeground="#17140b" if primary else theme.FG,
            relief=tk.FLAT, bd=0, padx=9, pady=4,
            font=("Segoe UI", 8, "bold"), cursor="hand2",
        )

    def _set_status(self, message):
        if self.win.winfo_exists():
            self.status_var.set(message)

    def _set_busy(self, busy, message):
        self._busy = busy
        self.sync_button.configure(state=tk.DISABLED if busy else tk.NORMAL)
        self._set_status(message)

    def _open_kali_terminal(self):
        """Open Kali so the user can run installed tools directly in Linux."""
        environment = inspect_environment()
        if not environment.kali_installed or environment.kali_wsl_version != 2:
            messagebox.showwarning(
                "Kali Linux is not ready",
                "Complete Kali Linux setup before opening its terminal.",
                parent=self.win,
            )
            return
        try:
            subprocess.Popen(
                ["wsl.exe", "--distribution", "kali-linux"],
                creationflags=getattr(subprocess, "CREATE_NEW_CONSOLE", 0),
            )
        except OSError as exc:
            messagebox.showerror("Could not open Kali Linux", str(exc), parent=self.win)
            return
        self._set_status("Kali terminal opened. Run installed tools directly in Kali.")

    def _refresh_indexes(self):
        if self._busy:
            return
        if not messagebox.askyesno(
            "Update Kali package lists",
            "Run sudo apt-get update inside Kali? A visible console will open so you can enter your Linux password.",
            parent=self.win,
        ):
            return
        try:
            process = subprocess.Popen(
                self.catalog.refresh_args(),
                creationflags=getattr(subprocess, "CREATE_NEW_CONSOLE", 0),
            )
        except OSError as exc:
            messagebox.showerror("Kali update could not start", str(exc), parent=self.win)
            return
        self._set_busy(True, "Updating Kali package lists in the separate console…")

        def worker():
            code = process.wait()
            def finish():
                self._set_busy(False, "Kali package lists updated." if code == 0 else "Kali package-list update failed.")
                if code == 0:
                    self._sync()
                else:
                    messagebox.showwarning(
                        "Kali update failed",
                        "Check the separate Kali console for the APT or sudo error, then retry.",
                        parent=self.win,
                    )
            try:
                self.win.after(0, finish)
            except (tk.TclError, RuntimeError):
                pass

        threading.Thread(target=worker, daemon=True).start()
    def _auto_sync_if_ready(self):
        """Load the catalogue automatically when a usable Kali WSL2 exists."""
        if self._busy or self.tools:
            return

        def worker():
            try:
                environment = inspect_environment()
            except Exception as exc:
                environment = None
                error = str(exc)
            else:
                error = None

            def finish():
                if not self.win.winfo_exists() or self.tools:
                    return
                if environment and environment.kali_installed and environment.kali_wsl_version == 2:
                    self._sync()
                    return
                detail = (
                    f"{environment.summary}: {environment.detail}"
                    if environment else f"Kali detection failed: {error}"
                )
                self._set_status(detail)
                self.empty_title.configure(text="KALI SETUP REQUIRED")
                self.empty_message.configure(
                    text=f"{detail} Open Kali Linux Setup, finish setup, then choose Sync catalogue."
                )
                self.empty_state.place(relx=0.5, rely=0.5, anchor="center")

            try:
                self.win.after(0, finish)
            except (tk.TclError, RuntimeError):
                pass

        threading.Thread(target=worker, daemon=True).start()

    def _auto_sync(self):
        """Load live Kali metadata on entry; never invent an offline catalogue."""
        if not self._busy and not self.tools:
            self._sync(show_errors=False)

    def _sync(self, *, show_errors=True):
        if self._busy:
            return
        self._sync_error = None
        self._set_busy(True, "Reading Kali's official package groups…")

        def worker():
            try:
                environment = inspect_environment()
                if not environment.kali_installed or environment.kali_wsl_version != 2:
                    raise KaliCatalogError(f"{environment.summary}: {environment.detail}")
                tools = self.catalog.discover()
                installed = self.catalog.installed_packages()
                error = None
            except Exception as exc:
                tools, installed, error = [], set(), str(exc)

            def finish():
                self._set_busy(False, "Catalogue sync failed." if error else "Kali catalogue synced from local APT metadata.")
                if error:
                    self._sync_error = error
                    self.tools = {}
                    self.installed = set()
                    self._render()
                    if show_errors:
                        messagebox.showerror(
                            "Kali catalogue unavailable",
                            f"{error}\n\nOpen Kali Linux Setup first. If Kali is ready, update package lists and sync again.",
                            parent=self.win,
                        )
                    return
                self._sync_error = None
                self.tools = {tool.package: tool for tool in tools}
                self.installed = installed
                self._render()
            try:
                self.win.after(0, finish)
            except (tk.TclError, RuntimeError):
                pass

        threading.Thread(target=worker, daemon=True).start()

    def _visible_tools(self):
        query = self.search_var.get().strip().lower()
        tier_filter = self.tier_var.get().lower()
        result = []
        for tool in self.tools.values():
            if tier_filter != "all tiers" and tool.tier != tier_filter:
                continue
            haystack = " ".join((
                tool.package, tool.name, tool.description, tool.category, tool.tier,
            )).lower()
            if query and query not in haystack:
                continue
            result.append(tool)
        return sorted(result, key=lambda item: (
            ("standard", "pro", "pro_max").index(item.tier), item.name.lower()
        ))

    def _package_status(self, tool):
        if tool.tier not in theme.get_unlocked_tiers():
            return "Locked"
        result = self.verification_results.get(tool.package)
        if result:
            if result.get("metadata_status") != "passed" or result.get("simulation_status") != "passed":
                return "Check failed"
            if result.get("installed_status") == "not_installed":
                return "Install needed"
            if result.get("installed_status") == "passed":
                if result.get("probe_status") == "passed":
                    return "Verified"
                if result.get("probe_status") == "manual_review_required":
                    return "Manual check"
                if result.get("probe_status") == "failed":
                    return "Probe failed"
        return "Installed" if tool.package in self.installed else "Available"

    def _render(self):
        if not self.win.winfo_exists():
            return
        children = self.table.get_children()
        if children:
            self.table.delete(*children)
        visible = self._visible_tools()
        for tool in visible:
            self.table.insert(
                "", "end", iid=tool.package,
                text=tool.package,
                values=(
                    tool.tier.replace("_", " ").title(),
                    tool.category,
                    self._package_status(tool),
                    tool.description,
                ),
            )
        self.count_var.set(f"{len(visible)} shown · {len(self.tools)} discovered")
        if visible:
            self.empty_state.place_forget()
        else:
            if self.tools:
                self.empty_title.configure(text="NO MATCHING TOOLS")
                self.empty_message.configure(
                    text="Try another search or change the tier filter to All tiers."
                )
            elif self._sync_error:
                environment_issue = any(
                    marker in self._sync_error.lower()
                    for marker in ("kali linux is not installed", "wsl is not installed",
                                   "windows required", "wsl needs attention",
                                   "kali linux needs wsl2")
                )
                self.empty_title.configure(
                    text="KALI SETUP REQUIRED" if environment_issue else "CATALOGUE SYNC FAILED"
                )
                self.empty_message.configure(
                    text=(
                        f"{self._sync_error}\n\nOpen Kali Linux Setup, finish setup, then sync again."
                        if environment_issue else
                        f"{self._sync_error}\n\nUpdate Kali package lists and retry the sync."
                    ),
                    wraplength=max(240, self.table.winfo_width() - 60),
                )
            else:
                self.empty_title.configure(text="CATALOGUE NOT SYNCED")
                self.empty_message.configure(
                    text="OPOSITE checks Kali automatically when this page opens. Use Sync catalogue to retry."
                )
            self.empty_state.place(relx=0.5, rely=0.5, anchor="center")

    def _show_details(self, _event=None):
        selected = self.table.selection()
        if not selected:
            return
        tool = self.tools.get(selected[0])
        if tool is None:
            return
        dialog = tk.Toplevel(self.win)
        dialog.title(f"OPOSITE — {tool.name}")
        dialog.configure(bg=theme.BG)
        dialog.geometry("560x390")
        dialog.transient(self.win)
        card = tk.Frame(dialog, bg=theme.CARD, padx=16, pady=14, highlightthickness=1, highlightbackground=theme.CARD_BORDER)
        card.pack(fill=tk.BOTH, expand=True, padx=12, pady=12)
        tk.Label(card, text=tool.name, bg=theme.CARD, fg=theme.FG, font=("Segoe UI", 14, "bold")).pack(anchor="w")
        tk.Label(card, text=f"{tool.tier.replace(chr(95), chr(32)).title()} · {tool.category}", bg=theme.CARD, fg=theme.GOLD_SOFT, font=("Segoe UI", 8, "bold")).pack(anchor="w", pady=(3, 10))
        tk.Label(card, text=tool.description, bg=theme.CARD, fg=theme.MUTED, font=("Segoe UI", 9), justify=tk.LEFT, wraplength=500).pack(anchor="w", fill=tk.X)
        tk.Label(card, text="Kali package", bg=theme.CARD, fg=theme.GOLD_SOFT, font=("Segoe UI", 8, "bold")).pack(anchor="w", pady=(14, 3))
        tk.Label(card, text=tool.package, bg=theme.CARD, fg=theme.FG, font=("Consolas", 9)).pack(anchor="w")
        if tool.version:
            tk.Label(card, text=f"Kali version: {tool.version}", bg=theme.CARD, fg=theme.MUTED, font=("Segoe UI", 8)).pack(anchor="w", pady=(3, 0))
        if tool.homepage:
            tk.Label(card, text=f"Upstream: {tool.homepage}", bg=theme.CARD, fg=theme.GOLD_SOFT, font=("Segoe UI", 8), wraplength=500, justify=tk.LEFT).pack(anchor="w", pady=(3, 0))
        command = f"sudo apt-get install --no-install-recommends {tool.package}"
        tk.Label(card, text="Install command", bg=theme.CARD, fg=theme.GOLD_SOFT, font=("Segoe UI", 8, "bold")).pack(anchor="w", pady=(12, 3))
        tk.Label(card, text=command, bg=theme.CARD_ALT, fg=theme.FG, font=("Consolas", 9), padx=8, pady=7, anchor="w").pack(fill=tk.X)
        tk.Label(card, text=f"After installation, check the package manual with: man {tool.package}. Executable names can differ from package names.", bg=theme.CARD, fg=theme.MUTED, font=("Segoe UI", 8), justify=tk.LEFT, wraplength=500).pack(anchor="w", pady=(10, 0))
        footer = tk.Frame(card, bg=theme.CARD)
        footer.pack(fill=tk.X, pady=(14, 0))
        def copy_command():
            dialog.clipboard_clear()
            dialog.clipboard_append(command)
            messagebox.showinfo("Copied", "Install command copied.", parent=dialog)
        self._button(footer, "Copy install command", copy_command).pack(side=tk.LEFT)
        self._button(footer, "Open tool guide", lambda: self._show_guide(tool, dialog)).pack(side=tk.LEFT, padx=(6, 0))
        self._button(footer, "Close", dialog.destroy).pack(side=tk.RIGHT)
    def _show_guide(self, tool: KaliTool, parent=None):
        """Show a package-specific guide without executing a security tool."""
        guide = build_tool_guide(tool)
        dialog = tk.Toplevel(parent or self.win)
        dialog.title(f"OPOSITE — {tool.name} guide")
        dialog.configure(bg=theme.BG)
        dialog.geometry("700x600")
        dialog.minsize(560, 440)
        owner = parent.winfo_toplevel() if parent is not None else self.win
        dialog.transient(owner)

        shell = tk.Frame(dialog, bg=theme.BG, padx=14, pady=12)
        shell.pack(fill=tk.BOTH, expand=True)
        card = tk.Frame(
            shell, bg=theme.CARD, padx=16, pady=14,
            highlightthickness=1, highlightbackground=theme.CARD_BORDER,
        )
        card.pack(fill=tk.BOTH, expand=True)
        tk.Label(
            card, text=f"{guide['name']}  ·  TOOL GUIDE",
            bg=theme.CARD, fg=theme.GOLD_SOFT,
            font=("Segoe UI", 13, "bold"),
        ).pack(anchor="w")
        tk.Label(
            card,
            text=f"{guide['tier'].replace('_', ' ').title()} · {guide['category']} · Kali package: {guide['package']}",
            bg=theme.CARD, fg=theme.MUTED, font=("Segoe UI", 8),
        ).pack(anchor="w", pady=(4, 10))
        tk.Label(
            card, text=guide["description"], bg=theme.CARD, fg=theme.FG,
            font=("Segoe UI", 9), justify=tk.LEFT, wraplength=620,
        ).pack(anchor="w", fill=tk.X)

        content = tk.Frame(card, bg=theme.CARD_ALT, padx=12, pady=10)
        content.pack(fill=tk.BOTH, expand=True, pady=(12, 0))
        tk.Label(
            content, text="FIND THE INSTALLED EXECUTABLE",
            bg=theme.CARD_ALT, fg=theme.GOLD_SOFT,
            font=("Segoe UI", 8, "bold"),
        ).pack(anchor="w")
        tk.Label(
            content,
            text="Package names and executable names can differ. This read-only command lists files installed by this package. Look for executable files under /usr/bin, /usr/sbin or the package's own application directory.",
            bg=theme.CARD_ALT, fg=theme.MUTED, font=("Segoe UI", 8),
            justify=tk.LEFT, wraplength=590,
        ).pack(anchor="w", pady=(4, 6))
        self._guide_command_row(content, guide["package_files_command"])

        tk.Label(
            content, text="VERIFIED LOCAL CHECKS",
            bg=theme.CARD_ALT, fg=theme.GOLD_SOFT,
            font=("Segoe UI", 8, "bold"),
        ).pack(anchor="w", pady=(12, 4))
        if guide["safe_checks"]:
            for check in guide["safe_checks"]:
                label = "Help output" if check["kind"] == "help" else "Version check"
                tk.Label(
                    content, text=label, bg=theme.CARD_ALT, fg=theme.MUTED,
                    font=("Segoe UI", 8, "bold"),
                ).pack(anchor="w", pady=(4, 2))
                self._guide_command_row(content, check["display"])
        else:
            reason = guide["manual_reason"] or "No fixed, non-interactive CLI probe is registered for this package yet."
            tk.Label(
                content, text=reason, bg=theme.CARD_ALT, fg=theme.MUTED,
                font=("Segoe UI", 8), justify=tk.LEFT, wraplength=590,
            ).pack(anchor="w", pady=(2, 4))

        tk.Label(
            content, text="MANUAL PAGE (IF PROVIDED BY THE PACKAGE)",
            bg=theme.CARD_ALT, fg=theme.GOLD_SOFT,
            font=("Segoe UI", 8, "bold"),
        ).pack(anchor="w", pady=(12, 4))
        self._guide_command_row(content, guide["man_page_command"])

        if guide["homepage"]:
            tk.Label(
                content, text=f"Official project / package homepage: {guide['homepage']}",
                bg=theme.CARD_ALT, fg=theme.GOLD_SOFT,
                font=("Segoe UI", 8), justify=tk.LEFT, wraplength=590,
            ).pack(anchor="w", pady=(12, 0))

        tk.Label(
            card,
            text="OPOSITE does not launch this tool. Review its own help and documentation, and only use it within systems you are authorized to assess.",
            bg=theme.CARD, fg=theme.MUTED, font=("Segoe UI", 8),
            justify=tk.LEFT, wraplength=620,
        ).pack(anchor="w", pady=(10, 0))
        self._button(card, "Close guide", dialog.destroy).pack(anchor="e", pady=(10, 0))

    def _guide_command_row(self, parent, command: str):
        row = tk.Frame(parent, bg=theme.CARD_ALT)
        row.pack(fill=tk.X, pady=2)
        tk.Label(
            row, text=command, bg=theme.CARD, fg=theme.FG,
            font=("Consolas", 8), padx=8, pady=6, anchor="w",
        ).pack(side=tk.LEFT, fill=tk.X, expand=True)

        def copy():
            parent.clipboard_clear()
            parent.clipboard_append(command)
            messagebox.showinfo("Copied", "Command copied to clipboard.", parent=parent)

        self._button(row, "Copy", copy).pack(side=tk.RIGHT, padx=(6, 0))

    def _select_visible(self):
        self.table.selection_set(self.table.get_children())

    def _selected_packages(self):
        packages = list(self.table.selection())
        locked = [package for package in packages if self.tools[package].tier not in theme.get_unlocked_tiers()]
        if locked:
            messagebox.showinfo(
                "Tier access required",
                f"{len(locked)} selected package(s) belong to a locked tier. They remain visible in the catalogue, but cannot be downloaded or installed on this plan.",
                parent=self.win,
            )
            return []
        return packages

    def _verify_selected(self):
        """Verify selected Kali packages one by one without installing or scanning."""
        if self._busy:
            return
        packages = self._selected_packages()
        if not packages:
            messagebox.showinfo("Select packages", "Select one or more tools first.", parent=self.win)
            return
        if not messagebox.askyesno(
            "Verify selected Kali packages",
            f"Check {len(packages)} selected package(s) individually? This reads local APT metadata, simulates installation, checks installed versions and runs fixed help/version probes only.\n\n"
            "Nothing will be installed, no package lists will be updated, and no scans or attacks will run.",
            parent=self.win,
        ):
            return
        self._set_busy(True, f"Verifying package 1 of {len(packages)}…")

        def worker():
            results = []
            for index, package in enumerate(packages, 1):
                try:
                    result = self.catalog.verify_package(package)
                except Exception as exc:
                    result = {
                        "package": package,
                        "tier": self.tools[package].tier,
                        "metadata_status": "error",
                        "candidate_version": "",
                        "simulation_status": "not_run",
                        "simulation_output": "",
                        "installed_status": "unknown",
                        "installed_version": "",
                        "probe_status": "not_run",
                        "probes": [],
                        "functional_test_status": "not_run",
                        "error": str(exc)[:1000],
                    }
                results.append(result)
                try:
                    self.win.after(
                        0,
                        lambda current=index, name=package: self._set_status(
                            f"Verifying {name} ({current}/{len(packages)})…"
                        ),
                    )
                except (tk.TclError, RuntimeError):
                    break

            report_path = Path.home() / ".oposite" / "kali-tool-verification.json"
            save_error = None
            try:
                report_path.parent.mkdir(parents=True, exist_ok=True)
                existing = {}
                if report_path.is_file():
                    try:
                        previous = json.loads(report_path.read_text(encoding="utf-8"))
                        if isinstance(previous, dict) and isinstance(previous.get("results"), dict):
                            existing = previous["results"]
                    except (OSError, ValueError):
                        existing = {}
                for result in results:
                    existing[result["package"]] = result
                report = {
                    "schema_version": 1,
                    "updated_at": datetime.now(timezone.utc).isoformat(),
                    "results": existing,
                }
                temporary = report_path.with_name(report_path.name + ".tmp")
                temporary.write_text(json.dumps(report, indent=2, sort_keys=True), encoding="utf-8")
                temporary.replace(report_path)
            except OSError as exc:
                save_error = str(exc)

            def finish():
                self.verification_results.update({item["package"]: item for item in results})
                passed = sum(
                    item["metadata_status"] == "passed"
                    and item["simulation_status"] == "passed"
                    for item in results
                )
                installed = sum(item["installed_status"] == "passed" for item in results)
                probed = sum(item["probe_status"] == "passed" for item in results)
                manual = sum(item["probe_status"] == "manual_review_required" for item in results)
                self._set_busy(False, f"Checked {len(results)} package(s). See the verification report.")
                self._render()
                detail = (
                    f"APT metadata and install simulation passed: {passed}/{len(results)}\n"
                    f"Already installed: {installed}/{len(results)}\n"
                    f"Help/version probes passed: {probed}\n"
                    f"Manual GUI/service review required: {manual}\n"
                    "Functional tests: not run."
                )
                if save_error:
                    detail += f"\n\nCould not save report: {save_error}"
                else:
                    detail += f"\n\nReport saved to:\n{report_path}"
                messagebox.showinfo("Kali verification complete", detail, parent=self.win)

            try:
                self.win.after(0, finish)
            except (tk.TclError, RuntimeError):
                pass

        threading.Thread(target=worker, daemon=True).start()

    def _launch_command(self, args, title):
        if self._busy:
            return
        try:
            flags = getattr(subprocess, "CREATE_NEW_CONSOLE", 0)
            process = subprocess.Popen(args, creationflags=flags)
        except OSError as exc:
            messagebox.showerror(title, str(exc), parent=self.win)
            return
        self._set_busy(True, f"{title} is running in the separate Kali console…")

        def worker():
            code = process.wait()
            def finish():
                self._set_busy(False, f"{title} completed." if code == 0 else f"{title} failed. Check the Kali console.")
                if code == 0:
                    self._sync()
                elif self.win.winfo_exists():
                    messagebox.showwarning(title, "The Kali command returned an error. Check the separate console for details.", parent=self.win)
            try:
                self.win.after(0, finish)
            except tk.TclError:
                pass

        threading.Thread(target=worker, daemon=True).start()

    def _download_selected(self):
        if self._busy:
            return
        packages = self._selected_packages()
        if not packages:
            messagebox.showinfo("Select packages", "Select one or more tools first.", parent=self.win)
            return
        if len(packages) == 1:
            args = self.catalog.download_args(packages[0], confirmed=True)
        else:
            args = self.catalog.download_many_args(packages, confirmed=True)
        if not messagebox.askyesno(
            "Download selected packages",
            f"Download {len(packages)} selected tool package(s) and their dependencies into Kali's APT cache?",
            parent=self.win,
        ):
            return
        self._launch_command(args, "Package download")

    def _install_selected(self):
        if self._busy:
            return
        packages = self._selected_packages()
        if not packages:
            messagebox.showinfo("Select packages", "Select one or more tools first.", parent=self.win)
            return
        if len(packages) != 1:
            messagebox.showinfo(
                "Install one package at a time",
                "Select one Kali package at a time so OPOSITE can verify each installation separately.",
                parent=self.win,
            )
            return
        if not messagebox.askyesno(
            "Install selected tools",
            f"Install {len(packages)} selected Kali tool package(s) and their dependencies?\n\n"
            "Kali may ask for your Linux password in the separate console.",
            parent=self.win,
        ):
            return
        args = (
            self.catalog.install_args(packages[0], confirmed=True)
            if len(packages) == 1
            else self.catalog.install_many_args(packages, confirmed=True)
        )
        self._set_busy(True, "Checking package availability and dependencies…")

        def worker():
            try:
                result = self.catalog.simulate_install(packages)
                error = (result.stderr or result.stdout or "APT could not resolve this selection").strip() if result.returncode else None
            except Exception as exc:
                error = str(exc)
            def finish():
                self._set_busy(False, "Package check failed." if error else "Package selection is ready to install.")
                if error:
                    messagebox.showerror("Kali package check failed", error, parent=self.win)
                else:
                    self._launch_command(args, "Kali installation")
            try:
                self.win.after(0, finish)
            except tk.TclError:
                pass

        threading.Thread(target=worker, daemon=True).start()

