"""Main Tools page backed exclusively by the local Kali package catalogue.

OPOSITE discovers, filters, downloads and installs Kali packages. Users
launch installed tools themselves in Kali; this panel does not execute tools.
"""
from __future__ import annotations

import tkinter as tk

from gui import theme
from gui.kali_catalog_window import KaliCatalogWindow


class ToolsPanel(tk.Frame):
    """Embed the Kali catalogue directly in the main workspace Tools page."""

    def __init__(self, master, *, on_setup=None):
        super().__init__(master, bg=theme.BG)
        self.catalogue = KaliCatalogWindow(
            self, embedded=True, on_setup=on_setup,
        )


def _add_paste_menu(entry: tk.Entry):
    """Add the standard Windows Cut/Copy/Paste/Select All context menu."""
    menu = tk.Menu(entry, tearoff=0)
    menu.add_command(label="Cut", command=lambda: entry.event_generate("<<Cut>>"))
    menu.add_command(label="Copy", command=lambda: entry.event_generate("<<Copy>>"))
    menu.add_command(label="Paste", command=lambda: entry.event_generate("<<Paste>>"))
    menu.add_separator()
    menu.add_command(label="Select All", command=lambda: entry.select_range(0, tk.END))

    def show(event):
        menu.tk_popup(event.x_root, event.y_root)

    entry.bind("<Button-3>", show)
