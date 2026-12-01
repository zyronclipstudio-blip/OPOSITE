"""
The "Tools" window: a plain list of every real tool OPOSITE can use,
whether it's already installed on this machine, and an Install button
for the ones that aren't - so getting set up is "click the ones you
want," not "type a command and hope it asks the right question."

This doesn't replace the auto-install-on-first-use flow in cli.py /
engine/installer.py - it's the same installer underneath (offer_install),
just reachable up front instead of only mid-scan.
"""

import shutil
import threading
import tkinter as tk
from tkinter import ttk

from engine import registry
from engine.installer import offer_install
from parser.explanations import get_explanation

_BG = "#0b0e14"
_PANEL = "#11151d"
_FG = "#d8e0ea"
_MUTED = "#7a8699"
_GOLD = "#d4af37"
_GOLD_SOFT = "#ebcd78"
_GREEN = "#3ec28f"
_FONT = ("Consolas", 10)
_FONT_BOLD = ("Consolas", 11, "bold")


def _display_name(tool_key: str, binary: str | None) -> str:
    explanation = get_explanation(tool_key)
    if explanation:
        # Explanation names are often suffixed "- Pro" for display; keep
        # just the tool's real name here, the tier already has its own column.
        return explanation.name.replace(" - Pro", "").strip()
    return binary or tool_key


class ToolsPanel(tk.Toplevel):
    def __init__(self, master, confirm_dialog_fn):
        super().__init__(master)
        self.title("OPOSITE - Tools")
        self.configure(bg=_BG)
        self.geometry("720x560")
        self.minsize(560, 400)
        self._confirm_dialog = confirm_dialog_fn
        self._rows: dict[str, dict] = {}

        self._build_layout()
        self._populate()

    def _build_layout(self):
        header = tk.Frame(self, bg=_PANEL, height=56)
        header.pack(fill=tk.X, side=tk.TOP)
        header.pack_propagate(False)
        tk.Label(
            header, text="Tools", bg=_PANEL, fg=_GOLD,
            font=("Consolas", 15, "bold"), padx=14,
        ).pack(side=tk.LEFT, pady=10)
        tk.Label(
            header,
            text="Pick what you want ready to go. Anything not installed yet "
                 "gets installed only when you click Install - nothing runs "
                 "on its own.",
            bg=_PANEL, fg=_MUTED, font=("Consolas", 9), wraplength=430,
            justify=tk.LEFT,
        ).pack(side=tk.LEFT, padx=(0, 10))

        container = tk.Frame(self, bg=_BG)
        container.pack(fill=tk.BOTH, expand=True)

        canvas = tk.Canvas(container, bg=_BG, highlightthickness=0)
        scrollbar = tk.Scrollbar(container, orient="vertical", command=canvas.yview)
        self.list_frame = tk.Frame(canvas, bg=_BG)

        self.list_frame.bind(
            "<Configure>", lambda e: canvas.configure(scrollregion=canvas.bbox("all"))
        )
        canvas.create_window((0, 0), window=self.list_frame, anchor="nw")
        canvas.configure(yscrollcommand=scrollbar.set)

        canvas.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        scrollbar.pack(side=tk.RIGHT, fill=tk.Y)

    def _populate(self):
        # Group by tier so Standard (free) tools show first, Pro after -
        # same ordering logic as the rest of the app.
        tools = sorted(
            registry._REGISTRY.keys(),
            key=lambda t: (registry.tier_for(t) != "standard", _display_name(t, registry.binary_for(t)).lower()),
        )

        last_tier = None
        for tool_key in tools:
            binary = registry.binary_for(tool_key)
            tier = registry.tier_for(tool_key)

            if tier != last_tier:
                label_text = "Standard (free)" if tier == "standard" else "Pro"
                section = tk.Label(
                    self.list_frame, text=label_text, bg=_BG, fg=_GOLD_SOFT,
                    font=_FONT_BOLD, anchor="w",
                )
                section.pack(fill=tk.X, padx=14, pady=(14, 4))
                last_tier = tier

            self._add_row(tool_key, binary)

    def _add_row(self, tool_key: str, binary: str | None):
        row = tk.Frame(self.list_frame, bg=_PANEL)
        row.pack(fill=tk.X, padx=12, pady=3)

        name = _display_name(tool_key, binary)
        tk.Label(
            row, text=name, bg=_PANEL, fg=_FG, font=_FONT, width=26,
            anchor="w",
        ).pack(side=tk.LEFT, padx=(10, 0), pady=8)

        status_var = tk.StringVar()
        status_label = tk.Label(
            row, textvariable=status_var, bg=_PANEL, font=_FONT, width=16,
            anchor="w",
        )
        status_label.pack(side=tk.LEFT)

        install_btn = tk.Button(
            row, text="Install", font=_FONT, bg=_GOLD, fg="#161200",
            activebackground=_GOLD_SOFT, relief=tk.FLAT, padx=10,
            command=lambda: self._install(tool_key, binary),
        )

        self._rows[tool_key] = {
            "status_var": status_var,
            "status_label": status_label,
            "install_btn": install_btn,
        }
        self._refresh_row(tool_key, binary)

    def _refresh_row(self, tool_key: str, binary: str | None):
        row = self._rows[tool_key]
        if binary is None:
            row["status_var"].set("built in")
            row["status_label"].configure(fg=_MUTED)
            row["install_btn"].pack_forget()
            return

        installed = shutil.which(binary) is not None
        if installed:
            row["status_var"].set("Installed")
            row["status_label"].configure(fg=_GREEN)
            row["install_btn"].pack_forget()
        else:
            row["status_var"].set("Not installed")
            row["status_label"].configure(fg=_MUTED)
            row["install_btn"].pack(side=tk.RIGHT, padx=10, pady=6)

    def _install(self, tool_key: str, binary: str):
        row = self._rows[tool_key]
        row["install_btn"].configure(state=tk.DISABLED, text="Installing...")

        def work():
            try:
                offer_install(binary, self._confirm_dialog)
            finally:
                self.after(0, lambda: self._after_install(tool_key, binary))

        threading.Thread(target=work, daemon=True).start()

    def _after_install(self, tool_key: str, binary: str):
        row = self._rows[tool_key]
        row["install_btn"].configure(state=tk.NORMAL, text="Install")
        self._refresh_row(tool_key, binary)
