"""Main Tools page backed exclusively by the local Kali package catalogue.

OPOSITE discovers, filters, downloads and installs Kali packages. Tool
execution happens in the user's Kali environment, not through a bundled
OPOSITE adapter registry.
"""
from __future__ import annotations

import tkinter as tk

from gui import theme
from gui.kali_catalog_window import KaliCatalogWindow


class ToolsPanel(tk.Frame):
    """Embed the Kali catalogue directly in the main workspace Tools page."""

    def __init__(self, master, *_legacy_callbacks, **_legacy_options):
        super().__init__(master, bg=theme.BG)
        self.catalogue = KaliCatalogWindow(self, embedded=True)
