"""
The "Tools" window: a plain list of every real tool OPOSITE can use,
whether it's already installed on this machine, an Install button for
the ones that aren't, and - the main point of this window - a Run
button so using a tool is "pick it from the list, type the target,
go," not "remember the right English phrase."

Run still goes through every safety step the typed-phrase path in
cli.py does, in the same order: Guardian's scope gate (checked for every
target, no override), the install-if-missing prompt, then the real scan.
Active and intrusive operations also require explicit confirmation.
Picking a tool from a list is a different way to name what you want;
it does not skip anything cli.py would have checked.
"""

import ctypes
import io
import os
import shutil
import threading
import tkinter as tk
import webbrowser
from contextlib import redirect_stdout, redirect_stderr
from tkinter import messagebox, scrolledtext

from engine import registry
from engine.adapters.base import check_binary
from engine.installer import offer_install
from guardian import guardian


def _add_paste_menu(entry: tk.Entry):
    """
    Tkinter's Entry has no right-click menu by default, so right-
    clicking to paste a copied link - the normal Windows habit - did
    nothing, even though Ctrl+V worked all along. This adds the
    Cut/Copy/Paste/Select All menu people expect.
    """
    menu = tk.Menu(entry, tearoff=0)
    menu.add_command(label="Cut", command=lambda: entry.event_generate("<<Cut>>"))
    menu.add_command(label="Copy", command=lambda: entry.event_generate("<<Copy>>"))
    menu.add_command(label="Paste", command=lambda: entry.event_generate("<<Paste>>"))
    menu.add_separator()
    menu.add_command(label="Select All", command=lambda: entry.select_range(0, tk.END))

    def _show(event):
        menu.tk_popup(event.x_root, event.y_root)

    entry.bind("<Button-3>", _show)
from parser.dictionary import Intent
from parser.explanations import get_explanation, annotate_jargon, EXPLANATIONS
from reporting import history
from reporting.formatter import format_result
from gui import theme
from gui.kali_catalog_window import KaliCatalogWindow
from gui.tool_operations import (
    TOOL_OPERATION_COMMANDS,
    LOCAL_NO_TARGET_TOOLS,
    LOCAL_OPERATION_TARGETS,
    operation_labels,
    build_operation_intent,
    operation_copy_commands,
    help_example_for_target,
    selected_help_target,
)
from engine.workflows import recommend_next_steps

_BG = theme.BG
_PANEL = theme.PANEL
_PANEL_ALT = theme.PANEL_ALT
_BORDER = theme.BORDER
_FG = theme.FG
_MUTED = theme.MUTED
_GOLD = theme.get_accent()
_GOLD_SOFT = theme.GOLD_SOFT
_CARD = theme.CARD
_CARD_BORDER = theme.CARD_BORDER
_CARD_ALT = theme.CARD_ALT
_CARD_HIGHLIGHT = theme.CARD_HIGHLIGHT
_GREEN = theme.SUCCESS
# Segoe UI for all interface chrome, matching oposite_gui.py - a clean
# system sans-serif instead of monospace everywhere. Genuinely raw
# output (the scan-result box in _show_result below) stays hardcoded
# to Consolas since that's unrelated to these two constants.
_FONT = theme.UI_FONT
_FONT_BOLD = theme.UI_FONT_BOLD


def _display_name(tool_key: str, binary: str | None) -> str:
    explanation = get_explanation(tool_key)
    if explanation:
        # Explanation names are often suffixed "- Pro" for display; keep
        # just the tool's real name here, the tier already has its own column.
        return explanation.name.replace(" - Pro", "").strip()
    return binary or tool_key


def _searchable_text(tool_key: str, binary: str | None) -> str:
    """
    Everything the search bar should match against for this tool - not
    just its name, but what it actually does, so typing "find leaked
    passwords" surfaces the right tool even if you don't know its name
    or the word "secret scanning".
    """
    parts = [_display_name(tool_key, binary), tool_key]
    explanation = get_explanation(tool_key)
    if explanation:
        parts.append(explanation.plain_summary)
        parts.append(explanation.why_it_matters)
    return " ".join(parts).lower()


def _enable_dark_titlebar(win: tk.Toplevel):
    """Apply dark native title-bar chrome to a Windows secondary window."""
    if os.name != "nt":
        return

    def apply():
        try:
            win.update_idletasks()
            hwnd = ctypes.c_void_p(win.winfo_id())
            value = ctypes.c_int(1)
            for attribute in (20, 19):
                result = ctypes.windll.dwmapi.DwmSetWindowAttribute(
                    hwnd, ctypes.c_uint(attribute),
                    ctypes.byref(value), ctypes.sizeof(value),
                )
                if result == 0:
                    break
        except Exception:
            pass  # Native chrome is cosmetic; never block a dialog.

    try:
        win.after(250, apply)
    except Exception:
        pass


def _add_exit_controls(win: tk.Toplevel):
    """
    Same "always a visible way out" rule as the main app's windows:
    Escape, Alt+Left, and a small arrow button in the corner. Kept as
    a standalone function here (rather than imported from
    oposite_gui.py) so this file has no dependency back on it.
    """
    _enable_dark_titlebar(win)
    win.bind("<Escape>", lambda _e: win.destroy())
    win.bind("<Alt-Left>", lambda _e: win.destroy())
    back_btn = tk.Button(
        win, text="←", font=("Segoe UI", 12, "bold"),
        bg=_PANEL, fg=_GOLD, activebackground=theme.CARD_HIGHLIGHT,
        activeforeground=_GOLD, relief=tk.FLAT, bd=0,
        width=2, command=win.destroy,
    )
    back_btn.place(x=6, y=6)


class ToolsPanel(tk.Frame):
    def __init__(self, master, confirm_install_fn, confirm_intent_fn, log_fn=None, run_command_fn=None, active_target_fn=None, on_target_activated=None):
        super().__init__(master)
        self.configure(bg=_BG)
        # Two different callbacks because they answer two different
        # questions: confirm_install_fn is "okay to install this
        # binary?" (takes plain text); confirm_intent_fn is Guardian's
        # own "okay to run this operation?" (takes the Intent object,
        # same as the typed-phrase path uses).
        self._confirm_install = confirm_install_fn
        self._confirm_intent = confirm_intent_fn
        # Optional: mirror what gets run here into the main terminal's
        # scrollback too, so there's one single visible log of
        # everything OPOSITE has done, whichever door you used to run
        # it - typed phrase or Tools panel button - instead of a run
        # from here only ever showing up in its own separate popup.
        self._log = log_fn or (lambda _text: None)
        self._run_command_fn = run_command_fn
        self._active_target_fn = active_target_fn
        self._on_target_activated = on_target_activated
        self._rows: dict[str, dict] = {}
        # Section header widgets and the tool_keys that belong under each,
        # so search can hide/show a whole section at once.
        self._sections: list[tuple[tk.Label, list[str]]] = []
        self._row_names: dict[str, str] = {}

        self._build_layout()
        self._populate()
    def _build_layout(self):
        # The workspace page already supplies the Tools title and subtitle.
        # Keep this as a compact action toolbar so the catalogue itself gets
        # the vertical space, especially on standard laptop displays.
        header = tk.Frame(
            self, bg=_CARD, height=42,
            highlightthickness=1, highlightbackground=_CARD_BORDER,
        )
        header.pack(fill=tk.X, side=tk.TOP)
        header.pack_propagate(False)
        tk.Label(
            header, text="CATALOGUE CONTROLS", bg=_CARD, fg=_GOLD_SOFT,
            font=("Segoe UI", 8, "bold"),
        ).pack(side=tk.LEFT, padx=16)
        tk.Button(
            header, text="Kali packages", font=("Segoe UI", 8, "bold"),
            bg=_CARD_ALT, fg=_GOLD, activebackground=_CARD_HIGHLIGHT,
            activeforeground=_GOLD, relief=tk.FLAT, bd=0, padx=10, pady=5,
            cursor="hand2",
            command=lambda: KaliCatalogWindow(self.winfo_toplevel()),
        ).pack(side=tk.LEFT, padx=(0, 8), pady=5)
        self._beginner_var = tk.BooleanVar(value=theme.get_beginner_mode())
        tk.Checkbutton(
            header, text="Explain more", variable=self._beginner_var,
            bg=_CARD, fg=_MUTED, selectcolor=_BG, activebackground=_CARD,
            activeforeground=_GOLD, font=("Segoe UI", 9),
            command=lambda: theme.set_beginner_mode(self._beginner_var.get()),
            cursor="hand2",
        ).pack(side=tk.RIGHT, padx=(8, 14), pady=7)
        tk.Button(
            header, text="Glossary", font=theme.UI_FONT_BOLD,
            bg=_CARD_ALT, fg=_FG, activebackground=_CARD_HIGHLIGHT,
            activeforeground=_FG, relief=tk.FLAT, bd=0, padx=12, pady=6,
            cursor="hand2", command=self._open_glossary,
        ).pack(side=tk.RIGHT, padx=(0, 4), pady=6)

        search_bar = tk.Frame(self, bg=_BG)
        search_bar.pack(fill=tk.X, padx=12, pady=(6, 4))
        tk.Label(
            search_bar, text="SEARCH TOOLS", bg=_BG, fg=_GOLD_SOFT,
            font=("Segoe UI", 9, "bold"),
        ).pack(side=tk.LEFT, padx=(0, 10))
        self._search_var = tk.StringVar()
        search_entry = tk.Entry(
            search_bar, textvariable=self._search_var, font=_FONT,
            bg=_CARD, fg=_FG, insertbackground=_FG, relief=tk.FLAT,
            highlightthickness=1, highlightbackground=_CARD_BORDER,
            highlightcolor=_GOLD, borderwidth=0,
        )
        search_entry.pack(side=tk.LEFT, fill=tk.X, expand=True, ipady=4, padx=(0, 2))
        _add_paste_menu(search_entry)
        search_entry.focus_set()
        self._search_var.trace_add("write", lambda *_a: self._filter())

        self._no_match_label = tk.Label(
            self, text="No tools match that search.", bg=_BG, fg=_MUTED,
            font=_FONT,
        )

        container = tk.Frame(self, bg=_BG)
        container.pack(fill=tk.BOTH, expand=True)

        canvas = tk.Canvas(container, bg=_BG, highlightthickness=0)
        scrollbar = tk.Scrollbar(container, orient="vertical", command=canvas.yview)
        self._catalogue_canvas = canvas
        self.list_frame = tk.Frame(canvas, bg=_BG)
        self._catalogue_window = canvas.create_window(
            (0, 0), window=self.list_frame, anchor="nw",
        )
        self._loading_label = tk.Label(
            self.list_frame, text="Loading tool catalogue…",
            bg=_BG, fg=_MUTED, font=_FONT,
        )
        self._loading_label.pack(anchor="w", padx=16, pady=18)

        self.list_frame.bind(
            "<Configure>", lambda e: canvas.configure(scrollregion=canvas.bbox("all"))
        )

        def fit_catalogue_width(event):
            # The embedded frame must follow the viewport width. Otherwise
            # fixed action columns can extend underneath the scrollbar on
            # smaller desktop windows.
            canvas.itemconfigure(self._catalogue_window, width=max(1, event.width))

        canvas.bind("<Configure>", fit_catalogue_width)
        canvas.configure(yscrollcommand=scrollbar.set)

        canvas.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        scrollbar.pack(side=tk.RIGHT, fill=tk.Y)

    _TIER_ORDER = {"standard": 0, "pro": 1, "pro_max": 2}
    _TIER_LABELS = {
        "standard": "Standard (free)",
        "pro": "Pro",
        "pro_max": "Pro Max",
    }

    def _populate(self):
        # Build the active catalogue in small UI-thread batches. Creating
        # every row in one callback can make Windows mark the app
        # "Not Responding" while the first catalogue view opens.
        self._tools_to_populate = sorted(
            registry.list_registered(),
            key=lambda t: (
                self._TIER_ORDER.get(registry.tier_for(t), 1),
                _display_name(t, registry.binary_for(t)).lower(),
            ),
        )
        self._populate_index = 0
        self._populate_last_tier = None
        self._populate_section = None
        self.after_idle(self._populate_batch)

    def _populate_batch(self):
        if self._populate_index == 0 and self._loading_label.winfo_exists():
            self._loading_label.destroy()

        stop = min(self._populate_index + 12, len(self._tools_to_populate))
        while self._populate_index < stop:
            tool_key = self._tools_to_populate[self._populate_index]
            self._populate_index += 1
            binary = registry.binary_for(tool_key)
            tier = registry.tier_for(tool_key)

            if tier != self._populate_last_tier:
                label_text = self._TIER_LABELS.get(tier, tier)
                if tier != "standard" and tier not in theme.get_unlocked_tiers():
                    label_text += " (locked)"
                section = tk.Label(
                    self.list_frame, text=label_text, bg=_BG, fg=_GOLD_SOFT,
                    font=_FONT_BOLD, anchor="w",
                )
                section.pack(fill=tk.X, padx=14, pady=(14, 4))
                self._populate_last_tier = tier
                self._populate_section = (section, [])
                self._sections.append(self._populate_section)

            self._add_row(tool_key, binary)
            self._row_names[tool_key] = _searchable_text(tool_key, binary)
            if self._populate_section is not None:
                self._populate_section[1].append(tool_key)

        if self._populate_index < len(self._tools_to_populate):
            self.after(1, self._populate_batch)
        elif self._search_var.get().strip():
            self._filter()

    def _filter(self):
        query = self._search_var.get().strip().lower()
        any_visible = False

        for section_label, tool_keys in self._sections:
            section_has_match = False
            for tool_key in tool_keys:
                row = self._rows[tool_key]["frame"]
                matches = query in self._row_names[tool_key]
                if matches:
                    section_has_match = True
                    any_visible = True
                    if not row.winfo_ismapped():
                        row.pack(fill=tk.X, padx=12, pady=3)
                else:
                    if row.winfo_ismapped():
                        row.pack_forget()

            if section_has_match:
                if not section_label.winfo_ismapped():
                    section_label.pack(fill=tk.X, padx=14, pady=(14, 4))
            else:
                if section_label.winfo_ismapped():
                    section_label.pack_forget()

        if any_visible:
            if self._no_match_label.winfo_ismapped():
                self._no_match_label.pack_forget()
        else:
            self._no_match_label.pack(pady=24)

    def _add_row(self, tool_key: str, binary: str | None):
        # Canvas-drawn rounded card shell: Tk Frames are square, so the
        # background polygon supplies the soft curved edge while the
        # inner frame keeps ordinary controls crisp and accessible.
        row = tk.Canvas(
            self.list_frame, bg=_BG, highlightthickness=0, bd=0, height=74,
        )
        row.pack(fill=tk.X, padx=10, pady=3)
        card_shape = row.create_polygon(
            12, 0, 120, 0, 132, 0, 140, 8, 140, 50, 132, 58, 12, 58, 4, 50,
            4, 8, 12, 0, smooth=True, splinesteps=18,
            fill=_CARD, outline=_CARD_BORDER, width=1,
        )
        card_content = tk.Frame(row, bg=_CARD)
        card_window = row.create_window(8, 7, anchor="nw", window=card_content)

        def resize_card(event=None):
            width = max(40, row.winfo_width())
            height = max(50, row.winfo_height())
            radius = min(12, height // 2)
            row.coords(card_shape,
                radius, 0, width - radius, 0, width, radius,
                width, height - radius, width - radius, height,
                radius, height, 0, height - radius, 0, radius,
            )
            row.itemconfigure(card_window, width=max(1, width - 16))

        def fit_card_height(_event=None):
            requested = max(66, card_content.winfo_reqheight() + 14)
            if abs(row.winfo_reqheight() - requested) > 2:
                row.configure(height=requested)

        row.bind("<Configure>", resize_card)
        card_content.bind("<Configure>", lambda _event: row.after_idle(fit_card_height))
        accent_edge = tk.Frame(card_content, bg=_CARD_BORDER, width=2)
        accent_edge.pack(side=tk.LEFT, fill=tk.Y, pady=7)

        name = _display_name(tool_key, binary)
        tier = registry.tier_for(tool_key)
        locked = tier != "standard" and tier not in theme.get_unlocked_tiers()

        # Reserve a fixed action column first. The description then gets
        # the remaining width instead of fighting the buttons for space.
        actions = tk.Frame(card_content, bg=_CARD)
        actions.pack(side=tk.RIGHT, padx=(6, 8), pady=6)

        name_col = tk.Frame(card_content, bg=_CARD)
        name_col.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=(10, 6), pady=7)

        explanation = get_explanation(tool_key)
        one_liner = explanation.plain_summary if explanation else "No description yet."

        name_label = tk.Label(
            name_col, text=name, bg=_CARD, fg=_FG,
            font=_FONT_BOLD, anchor="w", justify=tk.LEFT,
        )
        name_label.pack(fill=tk.X)
        description = tk.Label(
            name_col, text=one_liner, bg=_CARD, fg=_MUTED,
            font=("Segoe UI", 8), anchor="w", wraplength=360, justify=tk.LEFT,
        )
        description.pack(fill=tk.X, pady=(3, 0))

        def fit_name_column(event):
            wrap = max(120, min(520, event.width - 4))
            name_label.configure(wraplength=wrap)
            description.configure(wraplength=wrap)

        name_col.bind("<Configure>", fit_name_column)

        status_var = tk.StringVar()
        status_label = tk.Label(
            actions, textvariable=status_var, bg=_CARD_ALT, fg=_MUTED,
            font=("Segoe UI", 8, "bold"), width=13, anchor="center",
            padx=6, pady=4,
        )
        status_label.pack(side=tk.LEFT, padx=(0, 8))

        run_command = (
            (lambda: self._open_upgrade_page(tier)) if locked
            else (lambda: self._open_run_dialog(tool_key, name))
        )
        run_btn = tk.Button(
            actions, text="Unlock" if locked else "Run", font=_FONT_BOLD,
            bg=_GOLD, fg="#17140b", activebackground=_GOLD_SOFT,
            relief=tk.FLAT, bd=0, padx=12, pady=5, cursor="hand2",
            command=run_command,
        )
        run_btn.pack(side=tk.RIGHT, padx=(8, 0))

        help_btn = tk.Button(
            actions, text="Help", font=_FONT, bg=_CARD_ALT, fg=_FG,
            activebackground=_CARD_ALT, activeforeground=_FG,
            relief=tk.FLAT, bd=0, padx=10, pady=6, cursor="hand2",
            command=lambda: self._open_help(tool_key, name),
        )
        help_btn.pack(side=tk.RIGHT, padx=(8, 0))

        install_btn = tk.Button(
            actions, text="Download", font=_FONT, bg=_CARD_ALT, fg=_GOLD,
            activebackground=_CARD_ALT, activeforeground=_GOLD,
            relief=tk.FLAT, bd=0, padx=10, pady=6, cursor="hand2",
            command=lambda: self._install(tool_key, binary),
        )

        self._rows[tool_key] = {
            "frame": row,
            "name_label": name_label,
            "actions": actions,
            "status_var": status_var,
            "status_label": status_label,
            "install_btn": install_btn,
            "run_btn": run_btn,
        }
        self._refresh_row(tool_key, binary)

    def _refresh_row(self, tool_key: str, binary: str | None):
        row = self._rows[tool_key]
        if registry.is_paused(tool_key):
            row["status_var"].set("paused")
            row["status_label"].configure(fg=_MUTED)
            row["install_btn"].pack_forget()
            row["run_btn"].configure(state=tk.DISABLED)
            return

        if binary is None:
            row["install_btn"].pack_forget()
            if tool_key == "phone_scan":
                row["status_var"].set("paused")
                row["status_label"].configure(fg=_MUTED)
                row["run_btn"].configure(state=tk.DISABLED)
            else:
                row["status_var"].set("built in")
                row["status_label"].configure(fg=_MUTED)
                row["run_btn"].configure(state=tk.NORMAL)
            return

        # check_binary() (not a raw shutil.which) because a fair number
        # of tools only work via a resolved fallback command - a pip
        # package with no usable console-script file, or a git-cloned
        # script run straight with Python - with nothing named
        # "<binary>" ever appearing on PATH. Using shutil.which alone
        # left every one of those permanently stuck on "Not downloaded"
        # even right after a real, successful install.
        installed = check_binary(binary)
        if installed:
            row["status_var"].set("Downloaded")
            row["status_label"].configure(fg=_GREEN)
            row["install_btn"].pack_forget()
            row["run_btn"].configure(state=tk.NORMAL)
        else:
            row["status_var"].set("Not downloaded")
            row["status_label"].configure(fg=_MUTED)
            row["install_btn"].pack(side=tk.RIGHT, padx=(8, 0))
            # Run still works when not installed - it'll offer to
            # install first, same as the typed-phrase path does.
            row["run_btn"].configure(state=tk.NORMAL)

    def _open_upgrade_page(self, tier: str):
        tier_label = {"pro": "Pro", "pro_max": "Pro Max"}.get(
            tier, str(tier).replace("_", " ").title()
        )
        messagebox.showinfo(
            "Upgrade page unavailable",
            f"The {tier_label} upgrade page is currently unavailable. "
            "Your Standard tools remain available.",
            parent=self,
        )

    def _install(self, tool_key: str, binary: str):
        row = self._rows[tool_key]
        row["install_btn"].configure(state=tk.DISABLED, text="Downloading...")

        def work():
            # offer_install (and the installer plumbing under it) reports
            # progress with plain print() - fine in a terminal, invisible
            # in this windowed app. Capture it so the person actually
            # sees what happened instead of the button just quietly
            # going back to "Download" with no explanation either way.
            buf = io.StringIO()
            ok = False
            crashed = None
            try:
                with redirect_stdout(buf), redirect_stderr(buf):
                    ok = offer_install(binary, self._confirm_install)
            except Exception as e:
                crashed = e
            finally:
                output = buf.getvalue().strip()
                self.after(0, lambda: self._after_install(tool_key, binary, ok, output, crashed))

        threading.Thread(target=work, daemon=True).start()

    def _after_install(self, tool_key: str, binary: str, ok: bool, output: str, crashed: Exception | None):
        row = self._rows[tool_key]
        row["install_btn"].configure(state=tk.NORMAL, text="Download")
        self._refresh_row(tool_key, binary)

        if crashed is not None:
            messagebox.showerror(
                "Install failed",
                f"Something went wrong installing {binary}:\n\n{crashed}\n\n"
                "This has been a silent failure before now - it should at "
                "least show up like this going forward.",
                parent=self,
            )
            return

        if output:
            messagebox.showinfo(
                "Download complete" if ok else "Download didn't finish",
                output,
                parent=self,
            )
        elif not ok:
            messagebox.showwarning(
                "Download didn't finish",
                f"{binary} still isn't installed, and no further detail was "
                "given. Try again, or check your internet connection.",
                parent=self,
            )

    def _selected_help_target(self, authorized_targets):
        active_target = (
            self._active_target_fn()
            if callable(self._active_target_fn)
            else getattr(self.master, "active_target", None)
        )
        return selected_help_target(authorized_targets, active_target)

    # --- "how does this one work?" - no target, no download, just read ---

    def _open_help(self, tool_key: str, display_name: str):
        explanation = get_explanation(tool_key)

        dialog = tk.Toplevel(self)
        dialog.title(f"How it works - {display_name}")
        dialog.configure(bg=_PANEL)
        operations = TOOL_OPERATION_COMMANDS.get(tool_key, ())
        dialog.geometry("620x720" if operations else "520x420")
        dialog.minsize(480, 360)
        dialog.resizable(True, True)
        dialog.transient(self)
        _add_exit_controls(dialog)

        tk.Label(
            dialog, text=display_name, bg=_PANEL, fg=_GOLD,
            font=_FONT_BOLD, wraplength=520, justify=tk.LEFT,
        ).pack(anchor="w", padx=16, pady=(16, 10))

        if not explanation:
            tk.Label(
                dialog, text="A full explanation is not available for this tool yet. "
                "Open the tool's Run panel to see its supported operation and target fields.",
                bg=_PANEL, fg=_MUTED, font=_FONT, wraplength=500,
                justify=tk.LEFT,
            ).pack(anchor="w", padx=16)
            return

        beginner = theme.get_beginner_mode()
        summary = explanation.plain_summary
        why = explanation.why_it_matters
        if beginner:
            summary = annotate_jargon(summary)
            why = annotate_jargon(why)

        sections = [
            ("What it does", summary),
            ("Why it matters", why),
        ]
        if explanation.good_to_know:
            sections.append(("Good to know", explanation.good_to_know))

        for heading, body in sections:
            tk.Label(
                dialog, text=heading, bg=_PANEL, fg=_GOLD_SOFT,
                font=_FONT_BOLD,
            ).pack(anchor="w", padx=16, pady=(8, 0))
            tk.Label(
                dialog, text=body, bg=_PANEL, fg=_FG, font=_FONT,
                wraplength=520, justify=tk.LEFT,
            ).pack(anchor="w", padx=16, pady=(2, 0))

        copy_status = tk.StringVar(value="")

        def copy_command(command: str):
            try:
                dialog.clipboard_clear()
                dialog.clipboard_append(command)
                # Flush Tk's clipboard ownership before the help window closes.
                dialog.update()
                copy_status.set(
                    "Copied. Paste into the OPOSITE terminal and review the preview before confirming."
                )
            except tk.TclError:
                copy_status.set("The clipboard is unavailable. Select and copy the command text instead.")

        if operations:
            try:
                authorized_targets = guardian.load_scope()
            except Exception:
                authorized_targets = []

            local_target = tool_key in LOCAL_OPERATION_TARGETS
            active_target = self._selected_help_target(authorized_targets)
            target_var = tk.StringVar(
                value=active_target if active_target and not local_target
                else "example.com"
            )

            if not local_target:
                tk.Label(
                    dialog, text="Authorized target", bg=_PANEL, fg=_GOLD_SOFT,
                    font=_FONT_BOLD,
                ).pack(anchor="w", padx=16, pady=(12, 2))
                if authorized_targets:
                    tk.OptionMenu(
                        dialog, target_var, *authorized_targets,
                        command=lambda _value: render_operations(),
                    ).pack(anchor="w", padx=16)
                else:
                    tk.Label(
                        dialog,
                        text="No authorized website yet. Add one in Scope; the examples below use example.com.",
                        bg=_PANEL, fg=_MUTED, font=("Segoe UI", 9),
                        wraplength=520, justify=tk.LEFT,
                    ).pack(anchor="w", padx=16)

            tk.Label(
                dialog, text="Ready-to-copy commands", bg=_PANEL, fg=_GOLD_SOFT,
                font=_FONT_BOLD,
            ).pack(anchor="w", padx=16, pady=(12, 4))

            operations_area = tk.Frame(dialog, bg=_PANEL)
            operations_area.pack(fill=tk.BOTH, expand=True, padx=16, pady=(0, 4))
            canvas = tk.Canvas(operations_area, bg=_PANEL, highlightthickness=0, height=260)
            scrollbar = tk.Scrollbar(operations_area, orient="vertical", command=canvas.yview)
            commands_frame = tk.Frame(canvas, bg=_PANEL)
            window_id = canvas.create_window((0, 0), window=commands_frame, anchor="nw")
            commands_frame.bind(
                "<Configure>",
                lambda _event: canvas.configure(scrollregion=canvas.bbox("all")),
            )
            canvas.bind(
                "<Configure>",
                lambda event: canvas.itemconfigure(window_id, width=event.width),
            )
            canvas.configure(yscrollcommand=scrollbar.set)
            canvas.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
            scrollbar.pack(side=tk.RIGHT, fill=tk.Y)

            def render_operations(*_args):
                for child in commands_frame.winfo_children():
                    child.destroy()
                selected_target = None if local_target else target_var.get()
                try:
                    examples = operation_copy_commands(tool_key, selected_target)
                except ValueError as exc:
                    tk.Label(
                        commands_frame, text=str(exc), bg=_PANEL, fg=_MUTED,
                        font=_FONT, wraplength=480, justify=tk.LEFT,
                    ).pack(anchor="w", padx=4, pady=8)
                    return

                for label, command in examples:
                    row = tk.Frame(commands_frame, bg=_PANEL)
                    row.pack(fill=tk.X, pady=3)
                    tk.Label(
                        row, text=f"{label}\n{command}", bg=_PANEL, fg=_FG,
                        font=("Segoe UI", 9), wraplength=430,
                        justify=tk.LEFT, anchor="w",
                    ).pack(side=tk.LEFT, fill=tk.X, expand=True, padx=(4, 8), pady=5)
                    tk.Button(
                        row, text="Copy", font=("Segoe UI", 9, "bold"),
                        bg=_BG, fg=_GOLD, activebackground=theme.CARD_HIGHLIGHT,
                        activeforeground=_GOLD, relief=tk.GROOVE, padx=10,
                        command=lambda value=command: copy_command(value),
                    ).pack(side=tk.RIGHT, padx=4, pady=4)

            render_operations()
        else:
            try:
                authorized_targets = guardian.load_scope()
            except Exception:
                authorized_targets = []

            sample_phrase = explanation.example_phrase
            can_prefill = (
                help_example_for_target(tool_key, sample_phrase, "oposite-target.example")
                != sample_phrase
            )
            active_target = self._selected_help_target(authorized_targets)
            target_var = tk.StringVar(
                value=active_target if active_target and can_prefill else ""
            )
            example_var = tk.StringVar(
                value=help_example_for_target(
                    tool_key, sample_phrase, target_var.get() if target_var.get() else None
                )
            )

            if can_prefill:
                tk.Label(
                    dialog, text="Authorized target", bg=_PANEL, fg=_GOLD_SOFT,
                    font=_FONT_BOLD,
                ).pack(anchor="w", padx=16, pady=(12, 2))
                if authorized_targets:
                    def refresh_example(*_args):
                        example_var.set(
                            help_example_for_target(tool_key, sample_phrase, target_var.get())
                        )
                        example_label.configure(text=example_var.get())

                    tk.OptionMenu(
                        dialog, target_var, *authorized_targets,
                        command=lambda _value: refresh_example(),
                    ).pack(anchor="w", padx=16)
                else:
                    tk.Label(
                        dialog,
                        text="Add a website in Scope to prefill this example with your authorized target.",
                        bg=_PANEL, fg=_MUTED, font=("Segoe UI", 9),
                        wraplength=500, justify=tk.LEFT,
                    ).pack(anchor="w", padx=16)

            tk.Label(
                dialog, text="Example command", bg=_PANEL, fg=_GOLD_SOFT,
                font=_FONT_BOLD,
            ).pack(anchor="w", padx=16, pady=(12, 4))
            example_label = tk.Label(
                dialog, text=explanation.example_phrase, bg=_PANEL, fg=_FG,
                font=("Segoe UI", 9), wraplength=500, justify=tk.LEFT,
                anchor="w",
            )
            example_label.pack(anchor="w", padx=16, pady=(0, 8))
            example_label.configure(text=example_var.get())
            tk.Button(
                dialog, text="Copy example", font=("Segoe UI", 9, "bold"),
                bg=_BG, fg=_GOLD, activebackground=theme.CARD_HIGHLIGHT,
                activeforeground=_GOLD, relief=tk.GROOVE, padx=10,
                command=lambda: copy_command(example_var.get()),
            ).pack(anchor="e", padx=16, pady=(0, 8))

        tk.Label(
            dialog, textvariable=copy_status, bg=_PANEL, fg=_GREEN,
            font=("Segoe UI", 9), wraplength=520, justify=tk.LEFT,
        ).pack(anchor="w", padx=16, pady=(2, 4))

        close_btn = tk.Button(
            dialog, text="Got it", font=_FONT, bg=_GOLD, fg="#161200",
            activebackground=_GOLD_SOFT, relief=tk.FLAT, padx=16,
            command=dialog.destroy,
        )
        close_btn.pack(anchor="e", padx=16, pady=12)

    def _open_glossary(self):
        # "Search for how it works" instead of scanning a long list by
        # hand - every tool's plain-English explanation, searchable.
        existing = getattr(self, "_glossary_win", None)
        if existing is not None and existing.winfo_exists():
            existing.deiconify()
            existing.lift()
            existing.focus_force()
            return
        win = tk.Toplevel(self)
        self._glossary_win = win
        win.title("OPOSITE - glossary")
        win.configure(bg=_BG)
        win.geometry("520x480")
        _add_exit_controls(win)

        search_row = tk.Frame(win, bg=_BG)
        search_row.pack(fill=tk.X, padx=14, pady=14)
        tk.Label(search_row, text="Search:", bg=_BG, fg=_FG, font=_FONT_BOLD).pack(side=tk.LEFT, padx=(0, 8))
        query_var = tk.StringVar()
        entry = tk.Entry(
            search_row, textvariable=query_var, bg=_PANEL, fg=_FG,
            insertbackground=_FG, font=_FONT, relief=tk.FLAT,
        )
        entry.pack(side=tk.LEFT, fill=tk.X, expand=True, ipady=5)
        _add_paste_menu(entry)
        entry.focus_set()

        results = scrolledtext.ScrolledText(
            win, bg=_PANEL, fg=_FG, font=_FONT, wrap=tk.WORD,
            state=tk.DISABLED, borderwidth=0, padx=12, pady=12,
        )
        results.pack(fill=tk.BOTH, expand=True, padx=14, pady=(0, 14))

        all_entries = sorted(EXPLANATIONS.items(), key=lambda kv: kv[1].name)

        def render(*_args):
            query = query_var.get().strip().lower()
            results.configure(state=tk.NORMAL)
            results.delete("1.0", tk.END)
            shown = 0
            for key, exp in all_entries:
                haystack = f"{exp.name} {exp.plain_summary} {exp.why_it_matters} {key}".lower()
                if query and query not in haystack:
                    continue
                results.insert(tk.END, f"{exp.name}\n", "term")
                results.insert(tk.END, f"{exp.plain_summary}\n\n")
                shown += 1
            if shown == 0:
                results.insert(tk.END, "Nothing matches that search.")
            results.tag_config("term", foreground=_GOLD_SOFT, font=_FONT_BOLD)
            results.configure(state=tk.DISABLED)

        query_var.trace_add("write", render)
        render()

    # --- the actual "pick a tool, type a target, go" flow ---

    def _open_run_dialog(self, tool_key: str, display_name: str):
        explanation = get_explanation(tool_key)

        dialog = tk.Toplevel(self)
        dialog.title(f"Run - {display_name}")
        dialog.configure(bg=_PANEL)
        dialog.geometry("480x270")
        dialog.resizable(False, False)
        dialog.transient(self)
        dialog.grab_set()
        _add_exit_controls(dialog)

        tk.Label(
            dialog, text=display_name, bg=_PANEL, fg=_GOLD,
            font=_FONT_BOLD,
        ).pack(anchor="w", padx=16, pady=(16, 2))

        if explanation:
            tk.Label(
                dialog, text=explanation.plain_summary, bg=_PANEL, fg=_MUTED,
                font=("Segoe UI", 9), wraplength=420, justify=tk.LEFT,
            ).pack(anchor="w", padx=16, pady=(0, 10))

        choices = operation_labels(tool_key)
        operation_var = tk.StringVar(value=choices[0] if choices else "")
        if choices:
            tk.Label(
                dialog, text="Operation",
                bg=_PANEL, fg=_FG, font=_FONT,
            ).pack(anchor="w", padx=16, pady=(0, 2))
            tk.OptionMenu(dialog, operation_var, *choices).pack(
                anchor="w", padx=16, pady=(0, 8)
            )

        target_hint = (
            "Runs only on this Windows PC. No network target is used:"
            if tool_key in LOCAL_NO_TARGET_TOOLS
            else "Local project folder you're authorized to scan:"
            if tool_key in {"python_code_scan", "iac_scan", "code_scan", "go_code_scan"}
            else "Container image reference or tag:"
            if tool_key == "container_scan"
            else "Target (domain, URL, or IP you're authorized to test):"
        )
        tk.Label(
            dialog, text=target_hint,
            bg=_PANEL, fg=_FG, font=_FONT,
        ).pack(anchor="w", padx=16)

        recents = theme.get_recent_targets()
        target_var = tk.StringVar(value="" if tool_key in LOCAL_NO_TARGET_TOOLS else recents[0] if recents else "")
        entry = tk.Entry(
            dialog, textvariable=target_var, font=_FONT, bg=_BG, fg=_FG,
            insertbackground=_FG, relief=tk.FLAT,
        )
        entry.pack(fill=tk.X, padx=16, pady=(6, 14), ipady=6)
        if tool_key in LOCAL_NO_TARGET_TOOLS:
            entry.configure(state=tk.DISABLED)
        _add_paste_menu(entry)
        entry.focus_set()
        entry.select_range(0, tk.END)

        status_var = tk.StringVar()
        tk.Label(
            dialog, textvariable=status_var, bg=_PANEL, fg=_MUTED,
            font=("Segoe UI", 9), wraplength=420, justify=tk.LEFT,
        ).pack(anchor="w", padx=16)

        def submit():
            target = target_var.get().strip()
            if not target and tool_key not in LOCAL_NO_TARGET_TOOLS:
                status_var.set("Enter a target first.")
                return
            if tool_key in LOCAL_NO_TARGET_TOOLS:
                target = None
            try:
                intent = build_operation_intent(
                    tool_key, target, operation_var.get() if choices else ""
                )
            except ValueError as exc:
                status_var.set(str(exc))
                return

            run_btn.configure(state=tk.DISABLED, text="Running...")
            entry.configure(state=tk.DISABLED)
            if target:
                theme.add_recent_target(target)

            def work():
                self._log(f"oposite> [Tools] {display_name} -> {intent.description}")
                recommendations = []
                output = self._run_tool(
                    tool_key, target, intent=intent,
                    result_callback=lambda completed_intent, result: recommendations.extend(
                        recommend_next_steps(completed_intent.tool, completed_intent.target, result)
                    ),
                )
                self._log(output)
                self.after(
                    0,
                    lambda: self._show_result(
                        display_name, target or "This PC", output, dialog,
                        tuple(recommendations),
                    ),
                )

            threading.Thread(target=work, daemon=True).start()

        run_btn = tk.Button(
            dialog, text="Run", font=_FONT_BOLD, bg=_GOLD, fg="#161200",
            activebackground=_GOLD_SOFT, relief=tk.FLAT, padx=16, pady=4,
            command=submit,
        )
        run_btn.pack(anchor="e", padx=16, pady=(0, 16))
        dialog.bind("<Return>", lambda _e: submit())

    def _run_tool(self, tool_key: str, target: str | None, intent: Intent | None = None, result_callback=None) -> str:
        """
        Same safety sequence as the typed-phrase path: scope gate first,
        then the confirm-before-run gate, then install if missing, then
        the actual scan. A selected GUI operation is parsed before this
        method, so its structured options and risk classification are
        retained through Guardian and execution.
        """
        if intent is None:
            try:
                intent = build_operation_intent(tool_key, target, "")
            except ValueError as exc:
                return str(exc)

        tier_error = registry.tier_access_error(tool_key)
        if tier_error:
            return tier_error

        if not guardian.check_scope(target):
            added = self._confirm_intent_for_scope(target)
            if not added:
                history.record(tool_key, target or "This PC", intent.raw_phrase, "blocked")
                return (
                    f"'{target}' isn't in your authorized-testing scope, and "
                    "you chose not to add it - nothing was run."
                )
            guardian.add_to_scope(target)

        allowed = guardian.gate(intent, confirm_callback=self._confirm_intent)
        if not allowed:
            history.record(tool_key, target, intent.raw_phrase, "blocked")
            return "Cancelled - nothing was run."

        binary = registry.binary_for(tool_key)
        if binary and not offer_install(binary, confirm_callback=self._confirm_install):
            history.record(tool_key, target or "This PC", intent.raw_phrase, "error",
                            f"{binary} not available")
            return f"'{binary}' isn't installed, and you chose not to install it."

        options = getattr(intent, "extra", {})
        result = (
            registry.run(tool_key, target, options=options)
            if options else registry.run(tool_key, target)
        )
        if target and callable(self._on_target_activated):
            try:
                if target in guardian.load_scope():
                    self._on_target_activated(target)
            except Exception:
                pass  # active-target display state must never affect tool execution
        self.after(0, lambda: self._refresh_row(tool_key, binary))
        if result_callback is not None:
            try:
                result_callback(intent, result)
            except Exception:
                pass  # recommendations must never affect the completed scan
        return format_result(result)

    def _confirm_intent_for_scope(self, target: str) -> bool:
        # Reuses the same yes/no dialog Guardian's own confirm uses,
        # just with a scope-specific message - adding a target to
        # scope is itself something the person must explicitly agree
        # to, same as cli.py's "scope add" command requires.
        class _ScopeIntent:
            description = (
                f"Add '{target}' to your authorized-testing scope.\n\n"
                "Only add targets you actually have permission to test."
            )
        return self._confirm_intent(_ScopeIntent())

    def _show_result(
        self, display_name: str, target: str, output: str,
        parent_dialog: tk.Toplevel, recommended_steps=(),
    ):
        parent_dialog.destroy()

        win = tk.Toplevel(self)
        win.title(f"{display_name} - {target}")
        win.configure(bg=_BG)
        win.geometry("700x560" if recommended_steps else "640x480")
        _add_exit_controls(win)

        if recommended_steps:
            next_frame = tk.Frame(
                win, bg=_PANEL, highlightthickness=1,
                highlightbackground=_CARD_BORDER,
            )
            next_frame.pack(fill=tk.X, padx=10, pady=(10, 6))
            tk.Label(
                next_frame, text="SUGGESTED NEXT STEPS", bg=_PANEL, fg=_GOLD,
                font=("Segoe UI", 9, "bold"), anchor="w",
            ).pack(fill=tk.X, padx=10, pady=(8, 3))
            for action in recommended_steps[:3]:
                card = tk.Frame(next_frame, bg=_CARD_ALT, padx=9, pady=6)
                card.pack(fill=tk.X, padx=7, pady=3)
                tk.Label(
                    card, text=action.title, bg=_CARD_ALT, fg=_FG,
                    font=theme.UI_FONT_BOLD, anchor="w",
                ).pack(fill=tk.X)
                row = tk.Frame(card, bg=_CARD_ALT)
                row.pack(fill=tk.X, pady=(2, 0))
                tk.Label(
                    row, text=action.reason, bg=_CARD_ALT, fg=_MUTED,
                    font=("Segoe UI", 9), justify=tk.LEFT, anchor="w",
                    wraplength=430,
                ).pack(side=tk.LEFT, fill=tk.X, expand=True)
                tk.Button(
                    row, text="Run next step  ›", font=("Segoe UI", 9, "bold"),
                    bg=_GOLD, fg="#171308", activebackground=_GOLD_SOFT,
                    relief=tk.FLAT, cursor="hand2", padx=9,
                    command=lambda command=action.command: self._launch_recommended_step(win, command),
                ).pack(side=tk.RIGHT, padx=(8, 0))

        text = scrolledtext.ScrolledText(
            win, bg=_PANEL, fg=_FG, insertbackground=_FG, font=("Consolas", 10),
            wrap=tk.WORD, relief=tk.FLAT, padx=12, pady=12,
        )
        text.pack(fill=tk.BOTH, expand=True)
        text.insert(tk.END, output)
        text.configure(state=tk.DISABLED)

    def _launch_recommended_step(self, result_window: tk.Toplevel, command: str):
        """Hand the selected step back to the main command pipeline."""
        result_window.destroy()
        if callable(self._run_command_fn):
            self._run_command_fn(command)
            return
        entry = getattr(self.master, "entry", None)
        submit = getattr(self.master, "_on_submit", None)
        if entry is not None and callable(submit):
            entry.delete(0, tk.END)
            entry.insert(0, command)
            submit()
