"""Local-first Windows tool-manager workspace for OPOSITE.

The visible shell focuses on discovering tools, managing the Kali environment,
authorized scope, and recent activity. Legacy editor and explorer helpers are
kept isolated during migration and are not part of the primary manager surface.
"""

from __future__ import annotations

import math
import os
from pathlib import Path
import tkinter as tk
from tkinter import filedialog, messagebox, ttk

from gui import theme


_BG = theme.BG
_PANEL = theme.PANEL
_PANEL_ALT = theme.PANEL_ALT
_SURFACE = theme.SURFACE
_BORDER = theme.BORDER
_FG = theme.FG
_MUTED = theme.MUTED
_GOLD = theme.get_accent()
_GOLD_SOFT = theme.GOLD_SOFT
_CARD = theme.CARD
_CARD_BORDER = theme.CARD_BORDER
_CARD_ALT = theme.CARD_ALT
_GREEN = theme.SUCCESS
_MONO = ("Consolas", 10)
_UI = theme.UI_FONT
_UI_BOLD = theme.UI_FONT_BOLD
_MAX_PREVIEW_BYTES = 1_000_000
_IGNORED_DIRS = {".git", ".venv", "venv", "__pycache__", "node_modules", ".idea"}
_SENSITIVE_NAMES = {
    ".env", ".netrc", "_netrc", ".npmrc", ".pypirc", ".git-credentials",
    "credentials", "credentials.json", "secrets", "kubeconfig", "auth.json",
    "id_rsa", "id_ed25519", "id_ecdsa", "id_dsa", "service-account.json",
    "service_account.json", "google-application-credentials.json",
}
_SENSITIVE_DIRS = {
    ".ssh", ".aws", ".azure", ".kube", ".docker", ".gnupg", ".oposite",
}
_SENSITIVE_CONFIG_DIRS = {("gcloud",), ("gh",), ("azure",)}
_SENSITIVE_SUFFIXES = {
    ".pem", ".key", ".p12", ".pfx", ".keystore", ".jks", ".ppk",
    ".asc", ".gpg", ".pgp", ".p8", ".tfstate",
}


def is_safe_text_file(path: Path) -> bool:
    """Reject credential stores, private keys, and secret-looking paths."""
    if path.is_symlink():
        return False

    parts = tuple(part.lower() for part in path.parts)
    name = path.name.lower()

    if any(part in _SENSITIVE_DIRS for part in parts):
        return False
    if any(
        parts[index] == ".config" and parts[index + 1:index + 2] in _SENSITIVE_CONFIG_DIRS
        for index in range(len(parts) - 1)
    ):
        return False
    if name in _SENSITIVE_NAMES:
        return False
    if name.startswith((".env.", "secrets.", "credentials.", "id_rsa.", "id_ed25519.", "id_ecdsa.", "id_dsa.")):
        return False
    if ".tfstate" in path.suffixes:
        return False
    return not any(suffix in path.suffixes for suffix in _SENSITIVE_SUFFIXES)


def read_text_preview(path: Path) -> str:
    """Read a small UTF-8 text file without executing or modifying it."""
    if not is_safe_text_file(path):
        raise ValueError("This file looks like it may contain credentials or private keys.")
    if path.stat().st_size > _MAX_PREVIEW_BYTES:
        raise ValueError("This file is larger than the 1 MB preview limit.")
    data = path.read_bytes()
    if b"\x00" in data:
        raise ValueError("This appears to be a binary file and cannot be previewed as text.")
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError("This file is not valid UTF-8 text, so it was not opened.") from exc


class DesktopWorkspace:
    """Build and manage the desktop workbench around an existing OpositeApp."""

    def __init__(self, app):
        self.app = app
        self.app.workspace = self
        self.root = app.root
        self.current_path: Path | None = None
        self._paths: dict[str, Path] = {}
        self._dummy_items: set[str] = set()
        self._loaded_dirs: set[str] = set()
        self._open_files: dict[str, str] = {}
        self._active_file: str | None = None
        self._tab_buttons: dict[str, tk.Button] = {}
        self._build()
        self._show_welcome()

    def _build(self):
        self._configure_ttk()

        top = tk.Frame(
            self.root, bg=_CARD, height=58,
            highlightthickness=1, highlightbackground=_CARD_BORDER,
        )
        top.pack(side=tk.TOP, fill=tk.X)
        top.pack_propagate(False)
        # Existing update/offline banners are positioned relative to this header.
        self.app._header = top
        brand = tk.Frame(top, bg=_CARD)
        brand.pack(side=tk.LEFT, fill=tk.Y, padx=(16, 12))
        tk.Label(
            brand, text="OPOSITE", bg=_CARD, fg=_GOLD,
            font=("Segoe UI", 15, "bold"),
        ).pack(anchor="w", pady=(8, 0))
        tk.Label(
            brand, text="SECURITY PLATFORM", bg=_CARD, fg=_MUTED,
            font=("Segoe UI", 7, "bold"),
        ).pack(anchor="w", pady=(0, 7))
        tk.Frame(top, bg=_CARD_BORDER, width=1).pack(side=tk.LEFT, fill=tk.Y, pady=12)
        tk.Label(
            top, text="WINDOWS TOOL MANAGER", bg=_CARD, fg=_MUTED,
            font=("Segoe UI", 8, "bold"),
        ).pack(side=tk.LEFT, padx=14)

        # Keep one primary navigation route for each section. Tools, Scope,
        # History and Settings live in the activity rail; Dashboard remains
        # in the header because it has no matching rail destination.
        top_actions = tk.Frame(top, bg=_CARD)
        top_actions.pack(side=tk.RIGHT, padx=8)
        self.header_actions = top_actions
        self.app._header_actions = top_actions
        self._action(top_actions, "Scope", self.app._open_dashboard)

        workbench = tk.Frame(self.root, bg=_BG)
        workbench.pack(side=tk.TOP, fill=tk.BOTH, expand=True)

        self.activity = tk.Frame(
            workbench, bg=_CARD, width=58,
            highlightthickness=1, highlightbackground=_CARD_BORDER,
        )
        self.activity.pack(side=tk.LEFT, fill=tk.Y)
        self.activity.pack_propagate(False)
        self._activity_button("⌘", "Tools", self.app._open_tools_panel, active=True)
        self._activity_button("⌕", "History", self.app._open_history_search)
        self._activity_button("◎", "Scope", self.app._open_scope_manager)
        tk.Frame(self.activity, bg=_BORDER, height=1).pack(fill=tk.X, padx=8, pady=8)
        self._activity_button("?", "Help", self.app._open_help_center)
        tk.Frame(self.activity, bg=_CARD).pack(fill=tk.BOTH, expand=True)
        self._activity_button("⚙", "Settings", self.app._open_settings)

        self.sidebar = tk.Frame(
            workbench, bg=_CARD, width=228,
            highlightthickness=1, highlightbackground=_CARD_BORDER,
        )
        self.sidebar.pack(side=tk.LEFT, fill=tk.Y)
        self.sidebar.pack_propagate(False)
        sidebar_head = tk.Frame(self.sidebar, bg=_CARD)
        sidebar_head.pack(fill=tk.X, padx=14, pady=(14, 8))
        tk.Label(
            sidebar_head, text="LIBRARY", bg=_CARD, fg=_FG,
            font=_UI_BOLD,
        ).pack(side=tk.LEFT)
        # Project-folder browsing is retired from the manager surface.
        # Catalogue navigation lives in the activity rail and dashboard.

        self.workspace_label = tk.Label(
            self.sidebar, text="NO FOLDER OPEN", bg=_CARD, fg=_MUTED,
            font=("Segoe UI", 8, "bold"), anchor="w",
        )
        self.workspace_label.pack_forget()
        self.tree_host = tk.Frame(self.sidebar, bg=_CARD)
        self.tree_host.pack(fill=tk.BOTH, expand=True, padx=(6, 4), pady=(0, 8))
        self.tree = ttk.Treeview(self.tree_host, show="tree", selectmode="browse")
        self.tree.pack(fill=tk.BOTH, expand=True)
        self.tree.bind("<<TreeviewOpen>>", self._on_tree_open)
        self.tree.bind("<<TreeviewSelect>>", self._on_tree_select)

        # Give the empty explorer a clear, useful state instead of a large
        # blank panel. It disappears as soon as a real folder is opened.
        self.explorer_empty = theme.RoundedFrame(
            self.tree_host, bg=_CARD, fill=_CARD_ALT,
            outline=_CARD_BORDER, radius=theme.RADIUS_CARD,
            padx=13, pady=14,
        )
        tk.Label(
            self.explorer_empty, text="NO PROJECT OPEN",
            bg=_CARD_ALT, fg=_GOLD_SOFT,
            font=("Segoe UI", 8, "bold"), anchor="w",
        ).pack(fill=tk.X)
        tk.Label(
            self.explorer_empty, text="Your files, in one place.",
            bg=_CARD_ALT, fg=_FG,
            font=("Segoe UI", 10, "bold"), anchor="w",
        ).pack(fill=tk.X, pady=(5, 3))
        tk.Label(
            self.explorer_empty,
            text="Open a local folder to browse project files. Previews are read-only, and credential stores stay hidden.",
            bg=_CARD_ALT, fg=_MUTED, font=("Segoe UI", 8),
            justify=tk.LEFT, anchor="w", wraplength=170,
        ).pack(fill=tk.X)
        self.explorer_empty.place(
            relx=0.5, rely=0.42, relwidth=0.94, anchor="center",
        )

        editor_area = tk.Frame(workbench, bg=_BG)
        editor_area.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)

        self.tab_strip = tk.Frame(editor_area, bg=_CARD)
        self.tab_strip.pack(side=tk.TOP, fill=tk.X)
        self._welcome_tab = tk.Button(
            self.tab_strip, text="⌂  Welcome", bg=_CARD_ALT, fg=_FG,
            activebackground=_CARD_ALT, activeforeground=_GOLD, relief=tk.FLAT,
            bd=0, padx=14, pady=9, font=_UI_BOLD, command=self._show_welcome,
        )
        self._welcome_tab.pack(side=tk.LEFT)
        tk.Frame(self.tab_strip, bg=_BORDER, width=1).pack(side=tk.LEFT, fill=tk.Y, pady=5)

        self.editor = tk.Frame(editor_area, bg=_BG)
        self.editor.pack(fill=tk.BOTH, expand=True)

        status = tk.Frame(self.root, bg=_CARD, height=25, highlightthickness=1, highlightbackground=_CARD_BORDER)
        # Reserve the footer before the expanding workspace is laid out. If
        # it is packed afterwards, the workbench can consume its space.
        status.pack(side=tk.BOTTOM, fill=tk.X, before=workbench)
        status.pack_propagate(False)
        self.status_bar = status
        tk.Label(
            status, text="OPOSITE", bg=_CARD, fg=_GOLD,
            font=("Segoe UI", 8, "bold"), padx=9,
        ).pack(side=tk.LEFT)
        self.path_status = tk.Label(
            status, text="Tool manager", bg=_CARD, fg=_MUTED,
            font=("Segoe UI", 8), anchor="w",
        )
        self.path_status.pack(side=tk.LEFT, padx=(6, 16))
        self.app._active_target_status_var = tk.StringVar(
            value=f"ACTIVE TARGET: {getattr(self.app, 'active_target', None) or 'none'}"
        )
        tk.Label(
            status, textvariable=self.app._active_target_status_var,
            bg=_CARD, fg=_MUTED, font=("Segoe UI", 8),
            anchor="w", width=34,
        ).pack(side=tk.LEFT, padx=(0, 8))
        tk.Label(
            status, text="AUTHORIZED USE ONLY", bg=_CARD, fg=_GREEN,
            font=("Segoe UI", 8, "bold"),
        ).pack(side=tk.RIGHT, padx=10)
        tk.Label(
            status, text="LOCAL  •  WINDOWS", bg=_CARD, fg=_MUTED,
            font=("Segoe UI", 8), padx=8,
        ).pack(side=tk.RIGHT)

        self.tree_host.pack_forget()
        library_panel = tk.Frame(self.sidebar, bg=_CARD)
        library_panel.pack(fill=tk.BOTH, expand=True, padx=10, pady=(8, 12))
        tk.Label(library_panel, text="YOUR TOOLKIT", bg=_CARD, fg=_GOLD_SOFT,
                 font=("Segoe UI", 8, "bold"), anchor="w").pack(fill=tk.X, padx=5, pady=(5, 12))
        tk.Label(library_panel,
                 text="Discover security tools and manage installation through Kali Linux.",
                 bg=_CARD, fg=_MUTED, font=_UI, justify=tk.LEFT, wraplength=190
                 ).pack(fill=tk.X, padx=5, pady=(0, 16))
        for label, detail, command in (
            ("Browse catalogue", "Explore available tools", self.app._open_tools_panel),
            ("Kali Linux setup", "Configure your local environment", self.app._open_kali_setup),
            ("Authorized scope", "Manage approved targets", self.app._open_scope_manager),
            ("Archived history", "Review legacy run records", self.app._open_history_search),
        ):
            item = theme.RoundedFrame(
                library_panel, bg=_CARD, fill=_CARD_ALT,
                outline=_CARD_BORDER, radius=theme.RADIUS_CONTROL,
                padx=10, pady=8,
            )
            item.pack(fill=tk.X, pady=4)
            tk.Button(item, text=label, bg=_CARD_ALT, fg=_GOLD_SOFT,
                      activebackground=_CARD_ALT, activeforeground=_GOLD,
                      relief=tk.FLAT, bd=0, anchor="w", font=_UI_BOLD,
                      cursor="hand2", command=command).pack(fill=tk.X)
            tk.Label(item, text=detail, bg=_CARD_ALT, fg=_MUTED,
                     font=("Segoe UI", 8), anchor="w").pack(fill=tk.X, pady=(3, 0))

    def _configure_ttk(self):
        theme.configure_widget_styles(self.root)
        style = ttk.Style(self.root)
        style.configure(
            "Treeview", background=_CARD_ALT, fieldbackground=_CARD_ALT,
            foreground=_FG, borderwidth=0, relief=tk.FLAT,
            rowheight=28, font=theme.UI_FONT_SMALL,
        )
        # Remove the default bright Windows tree outline; the sidebar
        # already defines its boundary and should read as one surface.
        style.layout("Treeview", [("Treeview.treearea", {"sticky": "nswe"})])
        style.map(
            "Treeview", background=[("selected", theme.CARD_HIGHLIGHT)],
            foreground=[("selected", theme.GOLD_SOFT)],
        )
        style.configure(
            "Treeview.Heading", background=_CARD, foreground=_MUTED,
            relief=tk.FLAT, font=_UI_BOLD,
        )

    def _action(self, parent, label: str, command):
        button = tk.Button(
            parent, text=label, bg=_PANEL, fg=_MUTED,
            activebackground=_CARD_ALT, activeforeground=_FG,
            relief=tk.FLAT, bd=0, padx=10, pady=5,
            font=_UI_BOLD, cursor="hand2", command=command,
        )
        button.pack(side=tk.LEFT, padx=2, pady=4)
        button.bind("<Enter>", lambda _event, b=button: b.configure(bg=_CARD_ALT, fg=_FG))
        button.bind("<Leave>", lambda _event, b=button: b.configure(bg=_CARD, fg=_MUTED))
        return button

    def _activity_button(self, glyph: str, label: str, command, active: bool = False):
        # Draw every activity icon with the same Canvas strokes. Unicode
        # symbols vary between Windows font fallbacks and were visibly uneven.
        canvas = tk.Canvas(
            self.activity, width=44, height=44,
            bg=_CARD_ALT if active else _CARD,
            highlightthickness=0, bd=0, cursor="hand2",
        )
        canvas.pack(pady=(7, 1))
        ink = _GOLD if active else _MUTED
        stroke = 1.8
        if active:
            canvas.create_rectangle(0, 5, 3, 39, fill=_GOLD, outline="")
        cx, cy = 23, 22
        if label == "Explorer":
            canvas.create_rectangle(12, 11, 33, 33, outline=ink, width=stroke)
            canvas.create_line(12, 17, 33, 17, fill=ink, width=stroke)
            canvas.create_line(18, 22, 29, 22, fill=ink, width=stroke)
            canvas.create_line(18, 27, 27, 27, fill=ink, width=stroke)
        elif label == "History":
            canvas.create_oval(11, 10, 34, 33, outline=ink, width=stroke)
            canvas.create_line(cx, 15, cx, 22, 29, 26, fill=ink, width=stroke, capstyle=tk.ROUND)
        elif label == "Tools":
            canvas.create_rectangle(10, 12, 35, 32, outline=ink, width=stroke)
            canvas.create_line(15, 19, 19, 22, 15, 25, fill=ink, width=stroke)
            canvas.create_line(22, 25, 29, 25, fill=ink, width=stroke)
        elif label == "Scope":
            canvas.create_oval(11, 10, 34, 33, outline=ink, width=stroke)
            canvas.create_oval(17, 16, 28, 27, outline=ink, width=stroke)
            canvas.create_line(cx, 7, cx, 13, fill=ink, width=stroke)
            canvas.create_line(cx, 30, cx, 36, fill=ink, width=stroke)
            canvas.create_line(8, cy, 14, cy, fill=ink, width=stroke)
            canvas.create_line(32, cy, 38, cy, fill=ink, width=stroke)
        elif label == "Agents":
            canvas.create_oval(10, 10, 21, 21, outline=ink, width=stroke)
            canvas.create_oval(25, 10, 36, 21, outline=ink, width=stroke)
            canvas.create_oval(17, 24, 29, 36, outline=ink, width=stroke)
            canvas.create_line(20, 18, 26, 18, fill=ink, width=stroke)
            canvas.create_line(17, 21, 20, 27, fill=ink, width=stroke)
            canvas.create_line(29, 27, 32, 21, fill=ink, width=stroke)
        elif label == "Help":
            canvas.create_oval(11, 10, 34, 33, outline=ink, width=stroke)
            canvas.create_text(cx, cy, text="?", fill=ink, font=("Segoe UI", 15, "bold"))
        elif label == "Settings":
            canvas.create_oval(12, 11, 33, 32, outline=ink, width=stroke)
            canvas.create_oval(19, 18, 26, 25, outline=ink, width=stroke)
            for angle in range(0, 360, 45):
                x1 = cx + 11 * math.cos(math.radians(angle))
                y1 = cy + 11 * math.sin(math.radians(angle))
                x2 = cx + 15 * math.cos(math.radians(angle))
                y2 = cy + 15 * math.sin(math.radians(angle))
                canvas.create_line(x1, y1, x2, y2, fill=ink, width=stroke)
        label_text = label.upper()
        caption = tk.Label(
            self.activity, text=label_text, bg=_CARD,
            fg=_GOLD_SOFT if active else _MUTED,
            font=("Segoe UI", 7, "bold"), anchor="center",
        )
        caption.pack(fill=tk.X, padx=2, pady=(0, 5))

        def activate(_event=None):
            command()
            return "break"

        def hover(entered):
            canvas.configure(bg=_CARD_ALT if entered or active else _CARD)
            caption.configure(
                bg=_CARD_ALT if entered or active else _CARD,
                fg=_GOLD_SOFT if entered or active else _MUTED,
            )

        for widget in (canvas, caption):
            widget.bind("<Button-1>", activate)
            widget.bind("<Enter>", lambda _event: hover(True))
            widget.bind("<Leave>", lambda _event: hover(False))
        return canvas

    def _focus_explorer(self):
        self.sidebar.focus_set()
        self._show_welcome()

    def _record_smoke_section(self, title: str) -> None:
        """Keep the visible workspace tab in sync with the active section."""
        self.active_section = title
        tab = getattr(self, "_welcome_tab", None)
        if tab is not None and tab.winfo_exists():
            label = "Welcome" if title == "Welcome" else title
            tab.configure(text=f"⌂  {label}", command=self._show_welcome)
        state_file = os.environ.get("OPOSITE_GUI_SMOKE_STATE_FILE")
        if state_file:
            Path(state_file).write_text(title, encoding="utf-8")

    def show_section(self, title: str, subtitle: str):
        """Render a secondary product section inside the main workspace."""
        self._active_file = None
        for child in self.editor.winfo_children():
            child.destroy()
        page = tk.Frame(self.editor, bg=_BG)
        page.pack(fill=tk.BOTH, expand=True, padx=20, pady=16)
        self._record_smoke_section(title)
        heading = tk.Frame(page, bg=_BG)
        heading.pack(fill=tk.X, pady=(0, 14))
        tk.Label(
            heading, text="OPOSITE  /  WORKSPACE", bg=_BG, fg=_GOLD_SOFT,
            font=("Segoe UI", 8, "bold"),
        ).pack(anchor="w", pady=(0, 4))
        tk.Label(
            heading, text=title, bg=_BG, fg=_FG,
            font=("Segoe UI", 19, "bold"),
        ).pack(anchor="w", pady=(0, 4))
        subtitle_label = tk.Label(
            heading, text=subtitle, bg=_BG, fg=_MUTED,
            font=theme.UI_FONT, wraplength=640, justify=tk.LEFT,
        )
        subtitle_label.pack(anchor="w", fill=tk.X)
        heading.bind(
            "<Configure>",
            lambda event: subtitle_label.configure(
                wraplength=max(220, event.width - 8)
            ),
            add="+",
        )
        # Section content supplies its own card so the shared shell does not
        # create nested panels or waste the limited vertical workspace.
        return page

    def _show_welcome(self):
        self._welcome_tab.configure(text="⌂  Welcome", state=tk.NORMAL)
        self._active_file = None
        for child in self.editor.winfo_children():
            child.destroy()
        welcome = tk.Frame(self.editor, bg=_BG)
        welcome.pack(fill=tk.BOTH, expand=True, padx=20, pady=12)
        hero = theme.RoundedFrame(
            welcome, bg=_BG, fill=_CARD, outline=_CARD_BORDER,
            radius=theme.RADIUS_HERO, padx=16, pady=10,
        )
        hero.pack(fill=tk.X, pady=(0, 12))
        hero_copy = tk.Frame(hero, bg=_CARD)
        hero_copy.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        tk.Label(
            hero_copy, text="OPOSITE  /  LOCAL SECURITY PLATFORM",
            bg=_CARD, fg=_GOLD_SOFT, font=("Segoe UI", 8, "bold"),
        ).pack(anchor="w", pady=(0, 5))
        tk.Label(
            hero_copy, text="Your security workspace.",
            bg=_CARD, fg=_FG, font=("Segoe UI", 20, "bold"),
        ).pack(anchor="w")
        tk.Label(
            hero_copy,
            text="Discover offensive security tools, install them into Kali, and manage your local environment from one clean workspace.",
            bg=_CARD, fg=_MUTED, font=theme.UI_FONT, wraplength=510,
            justify=tk.LEFT,
        ).pack(anchor="w", pady=(6, 0))

        # Small animated radar motif: visual telemetry only, never a claim
        # that a scan or security operation is running.
        radar = tk.Canvas(
            hero, width=142, height=112, bg=_CARD,
            highlightthickness=0, bd=0,
        )
        radar.pack(side=tk.RIGHT, padx=(12, 0), pady=2)
        radar.create_rectangle(4, 4, 138, 108, outline=theme.GRID, width=1)
        for x in range(18, 139, 19):
            radar.create_line(x, 5, x, 107, fill=theme.GRID, width=1)
        for y in range(20, 109, 19):
            radar.create_line(5, y, 137, y, fill=theme.GRID, width=1)
        cx, cy = 71, 56
        for radius in (16, 30, 44):
            radar.create_oval(
                cx-radius, cy-radius, cx+radius, cy+radius,
                outline=theme.CYBER_DIM if radius != 44 else _CARD_BORDER,
                width=1,
            )
        radar.create_line(cx, 12, cx, 100, fill=theme.GRID, width=1)
        radar.create_line(9, cy, 133, cy, fill=theme.GRID, width=1)
        radar.create_oval(cx-3, cy-3, cx+3, cy+3, fill=_GOLD, outline="")
        sweep = {"angle": 0}

        def animate_radar():
            if not radar.winfo_exists():
                return
            radar.delete("sweep")
            angle = math.radians(sweep["angle"])
            end_x = cx + 42 * math.cos(angle)
            end_y = cy + 42 * math.sin(angle)
            radar.create_line(cx, cy, end_x, end_y, fill=theme.CYBER, width=2, tags="sweep")
            radar.create_oval(end_x-2, end_y-2, end_x+2, end_y+2,
                              fill=theme.CYBER, outline="", tags="sweep")
            sweep["angle"] = (sweep["angle"] + 4) % 360
            radar.after(70, animate_radar)

        animate_radar()
        tk.Label(
            welcome, text="YOUR WORKFLOW", bg=_BG, fg=_GOLD,
            font=("Segoe UI", 8, "bold"),
        ).pack(anchor="w", pady=(0, 3))

        # Keep the quick actions compact enough to remain visible in the
        # workspace while retaining readable titles and descriptions.
        actions = theme.RoundedFrame(
            welcome, bg=_BG, fill=_CARD, outline=_CARD_BORDER,
            radius=theme.RADIUS_CARD, padx=5, pady=4,
        )
        actions.pack(anchor="w", fill=tk.X)
        self.welcome_actions = actions
        actions.grid_columnconfigure(0, weight=1, uniform="welcome-actions")
        actions.grid_columnconfigure(1, weight=1, uniform="welcome-actions")
        action_items = (
            ("Discover Tools", "Browse the curated catalogue and review each tool.", self.app._open_tools_panel),
            ("Kali Linux Setup", "Configure the local environment used for installations.", self.app._open_kali_setup),
            ("Authorized Scope", "Manage systems you own or have permission to test.", self.app._open_scope_manager),
            ("Archived History", "Review legacy run records.", self.app._open_history_search),
        )
        for index, (title, detail, command) in enumerate(action_items):
            row = theme.RoundedFrame(
                actions, bg=_CARD, fill=_CARD_ALT,
                outline=_CARD_BORDER, radius=theme.RADIUS_CONTROL,
                cursor="hand2", padx=8, pady=6,
            )
            row.grid(
                row=index // 2, column=index % 2, sticky="nsew",
                padx=3, pady=3,
            )
            tk.Frame(row, bg=_GOLD, width=3).pack(side=tk.LEFT, fill=tk.Y, padx=(0, 8))
            body = tk.Frame(row, bg=_CARD_ALT)
            body.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
            tk.Button(
                body, text=f"{title}  ›", bg=_CARD_ALT, fg=_GOLD,
                activebackground=_CARD_ALT, activeforeground=_GOLD,
                relief=tk.FLAT, bd=0, anchor="w", font=_UI_BOLD,
                cursor="hand2", command=command,
            ).pack(fill=tk.X, anchor="w")
            detail_label = tk.Label(
                body, text=detail, bg=_CARD_ALT, fg=_MUTED, font=_UI,
                anchor="w", justify=tk.LEFT, wraplength=260, cursor="hand2",
            )
            detail_label.pack(fill=tk.X, anchor="w", pady=(2, 0))
            detail_label.bind("<Button-1>", lambda _event, fn=command: fn())
        self._record_smoke_section("Welcome")

    def _open_folder(self):
        selected = filedialog.askdirectory(parent=self.root, title="Open a local project folder")
        if not selected:
            return
        folder = Path(selected).expanduser().resolve()
        if not folder.is_dir():
            messagebox.showerror("Open Folder", "That location is not a folder.", parent=self.root)
            return
        self.current_path = folder
        self.workspace_label.configure(text=folder.name.upper() or str(folder).upper())
        self.path_status.configure(text=str(folder))
        self._refresh_tree()

    def _refresh_tree(self):
        self.tree.delete(*self.tree.get_children())
        self._paths.clear()
        self._dummy_items.clear()
        self._loaded_dirs.clear()
        if self.current_path is None:
            self.explorer_empty.place(
                relx=0.5, rely=0.42, relwidth=0.94, anchor="center",
            )
            return
        self.explorer_empty.place_forget()
        root_id = str(self.current_path)
        self._paths[root_id] = self.current_path
        self.tree.insert("", tk.END, iid=root_id, text=self.current_path.name or str(self.current_path))
        self._add_dummy(root_id)
        self.tree.item(root_id, open=True)
        self._populate(root_id)

    def _add_dummy(self, parent_id: str):
        dummy = f"__loading__{len(self._dummy_items)}_{len(self._paths)}"
        self._dummy_items.add(dummy)
        self.tree.insert(parent_id, tk.END, iid=dummy, text="Loading…")

    def _populate(self, item_id: str):
        for child in self.tree.get_children(item_id):
            if child in self._dummy_items:
                self.tree.delete(child)
                self._dummy_items.discard(child)
        folder = self._paths.get(item_id)
        if folder is None or not folder.is_dir() or item_id in self._loaded_dirs:
            return
        try:
            entries = sorted(folder.iterdir(), key=lambda item: (not item.is_dir(), item.name.casefold()))
        except (PermissionError, OSError):
            return
        self._loaded_dirs.add(item_id)
        visible = 0
        for path in entries:
            if path.is_symlink() or path.name.startswith(".") or (path.is_dir() and path.name.lower() in _IGNORED_DIRS):
                continue
            child_id = str(path)
            self._paths[child_id] = path
            self.tree.insert(item_id, tk.END, iid=child_id, text=path.name)
            if path.is_dir():
                self._add_dummy(child_id)
            visible += 1
            if visible >= 250:
                break

    def _on_tree_open(self, _event=None):
        selected = self.tree.focus()
        if selected:
            self._populate(selected)

    def _on_tree_select(self, _event=None):
        selected = self.tree.selection()
        if not selected:
            return
        path = self._paths.get(selected[0])
        if path is not None and path.is_file():
            self._open_file(path)

    def _open_file(self, path: Path):
        try:
            root = self.current_path.resolve() if self.current_path else path.parent.resolve()
            resolved = path.resolve()
            if not resolved.is_relative_to(root):
                raise ValueError("Files outside the selected workspace cannot be previewed.")
            content = read_text_preview(resolved)
        except (OSError, ValueError) as exc:
            messagebox.showwarning("File preview", str(exc), parent=self.root)
            return
        key = str(resolved)
        self._open_files[key] = content
        self._active_file = key
        self._render_tabs()
        self._render_file(key)

    def _render_tabs(self):
        for child in list(self.tab_strip.winfo_children())[2:]:
            child.destroy()
        self._tab_buttons.clear()
        for key in self._open_files:
            name = Path(key).name
            active = key == self._active_file
            tab = tk.Frame(self.tab_strip, bg=_CARD_ALT if active else _CARD)
            tab.pack(side=tk.LEFT)
            button = tk.Button(
                tab, text=name, bg=_CARD_ALT if active else _CARD,
                fg=_FG if active else _MUTED, activebackground=_CARD_ALT,
                activeforeground=_GOLD, relief=tk.FLAT, bd=0, padx=10, pady=9,
                font=_UI, command=lambda k=key: self._select_file(k),
            )
            button.pack(side=tk.LEFT)
            close = tk.Button(
                tab, text="×", bg=_CARD_ALT if active else _CARD,
                fg=_MUTED, activebackground=theme.CARD_HIGHLIGHT, activeforeground=_GOLD,
                relief=tk.FLAT, bd=0, padx=7, pady=9, font=_UI,
                command=lambda k=key: self.close_file(k),
            )
            close.pack(side=tk.LEFT)
            self._tab_buttons[key] = tab

    def _select_file(self, key: str):
        self._active_file = key
        self._render_tabs()
        self._render_file(key)

    def _render_file(self, key: str):
        for child in self.editor.winfo_children():
            child.destroy()
        bar = tk.Frame(self.editor, bg=_CARD, height=28)
        bar.pack(side=tk.TOP, fill=tk.X)
        bar.pack_propagate(False)
        tk.Label(
            bar, text=f"  {key}", bg=_CARD, fg=_MUTED, font=_UI,
        ).pack(side=tk.LEFT, fill=tk.Y)
        tk.Label(
            bar, text="READ-ONLY PREVIEW", bg=_CARD, fg=_GOLD,
            font=("Segoe UI", 8, "bold"),
        ).pack(side=tk.RIGHT, padx=12)
        view = scrolledtext.ScrolledText(
            self.editor, bg=_BG, fg=_FG, insertbackground=_FG, font=_MONO,
            wrap=tk.NONE, state=tk.NORMAL, borderwidth=0, padx=16, pady=12,
        )
        view.pack(fill=tk.BOTH, expand=True)
        view.insert("1.0", self._open_files[key])
        view.configure(state=tk.DISABLED)

    def close_file(self, key: str):
        self._open_files.pop(key, None)
        if self._active_file == key:
            self._active_file = next(iter(self._open_files), None)
        self._render_tabs()
        if self._active_file:
            self._render_file(self._active_file)
        else:
            self._show_welcome()

