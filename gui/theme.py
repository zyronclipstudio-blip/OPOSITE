"""
Small, shared settings store for the desktop app: accent color choice,
recently-used targets, and a "explain more" beginner mode flag. Kept as
plain JSON in the user's home folder so both oposite_gui.py and
tools_panel.py read the same values without importing each other.
"""

import json
import os
import tkinter as tk
from tkinter import ttk
import tkinter.font as tkfont

_CONFIG_DIR = os.path.join(os.path.expanduser("~"), ".oposite")
_CONFIG_FILE = os.path.join(_CONFIG_DIR, "settings.json")

# Shared Windows typography. Segoe UI is available on supported Windows
# versions and gives OPOSITE a clean, restrained product UI without
# depending on a bundled font or a network download.
UI_FONT_FAMILY = "Segoe UI"
UI_FONT = (UI_FONT_FAMILY, 10)
UI_FONT_SMALL = (UI_FONT_FAMILY, 9)
UI_FONT_BOLD = (UI_FONT_FAMILY, 10, "bold")
UI_FONT_HEADING = (UI_FONT_FAMILY, 16, "bold")
UI_FONT_TITLE = (UI_FONT_FAMILY, 24, "bold")

# Shared OPOSITE desktop palette. Major panes use warm graphite cards with
# a restrained gold edge; gold remains an accent rather than a bright fill.
BG = "#080c12"
PANEL = "#0e151e"
PANEL_ALT = "#131e29"
SURFACE = "#0b1119"
BORDER = "#263747"
CARD = "#111a24"
CARD_BORDER = "#695326"
CARD_ALT = "#172432"
FG = "#edf3f8"
MUTED = "#91a0af"
GOLD_SOFT = "#f0d58c"
CARD_HIGHLIGHT = "#282315"
CARD_SHADOW = "#05080d"
# Restrained technical accents: gold remains the brand color; cool cyan is
# reserved for system telemetry and decorative cyber details.
CYBER = "#55d6d0"
CYBER_DIM = "#1d777c"
GRID = "#1a2b39"
SUCCESS = "#62c99b"
WARNING = "#e3b45e"
DANGER = "#e47770"

# Shared spacing and shape tokens. Keep curves shallow and controls compact:
# this is a precision desktop workspace, not a stack of oversized pills.
SPACE_2XS = 2
SPACE_XS = 4
SPACE_SM = 6
SPACE_MD = 10
SPACE_LG = 14
SPACE_XL = 18
RADIUS_CONTROL = 6
RADIUS_CARD = 9
RADIUS_HERO = 11


class RoundedFrame(tk.Frame):
    """Frame with a small, smoothly rounded card surface behind its children.

    Child widgets should use the frame's normal padx/pady so they stay clear
    of the curved corners. The Canvas is lowered behind those widgets.
    """

    def __init__(
        self, master, *, fill, outline=None, radius=RADIUS_CARD,
        border_width=1, **kwargs,
    ):
        background = kwargs.pop("bg", kwargs.pop("background", None))
        if background is None:
            try:
                background = master.cget("bg")
            except (tk.TclError, AttributeError):
                background = BG
        super().__init__(
            master, bg=background, bd=0, highlightthickness=0, **kwargs,
        )
        self._surface_fill = fill
        self._surface_outline = outline or CARD_BORDER
        self._surface_radius = max(3, int(radius))
        self._surface_border_width = max(0, int(border_width))
        self._surface_canvas = tk.Canvas(
            self, bg=background, bd=0, highlightthickness=0,
            takefocus=0, relief=tk.FLAT,
        )
        self._surface_canvas.place(x=0, y=0, relwidth=1, relheight=1)
        self._surface_canvas.tk.call("lower", self._surface_canvas._w)
        self.bind("<Configure>", self._draw_surface, add="+")

    def _draw_surface(self, event=None):
        canvas = self._surface_canvas
        try:
            # Tk can deliver a queued Configure event while a parent is being
            # destroyed. The child Canvas may already be gone at that point.
            if not self.winfo_exists() or not canvas.winfo_exists():
                return
            width = max(0, int(event.width if event else self.winfo_width()))
            height = max(0, int(event.height if event else self.winfo_height()))
            canvas.delete("surface")
            if width < 4 or height < 4:
                return
            inset = self._surface_border_width / 2
            left = inset
            top = inset
            right = max(left + 1, width - inset)
            bottom = max(top + 1, height - inset)
            radius = min(
                self._surface_radius,
                max(2, (right - left) / 2),
                max(2, (bottom - top) / 2),
            )
            points = (
                left + radius, top,
                right - radius, top,
                right - radius / 2, top,
                right, top + radius / 2,
                right, top + radius,
                right, bottom - radius,
                right, bottom - radius / 2,
                right - radius / 2, bottom,
                right - radius, bottom,
                left + radius, bottom,
                left + radius / 2, bottom,
                left, bottom - radius / 2,
                left, bottom - radius,
                left, top + radius,
                left, top + radius / 2,
                left + radius / 2, top,
            )
            canvas.create_polygon(
                points, smooth=True, splinesteps=16,
                fill=self._surface_fill,
                outline=self._surface_outline if self._surface_border_width else "",
                width=self._surface_border_width,
                tags="surface",
            )
        except tk.TclError:
            # Ignore only teardown races; the widget is already being removed.
            return


def configure_widget_styles(root):
    """Apply one compact graphite/gold style to shared ttk controls."""
    style = ttk.Style(root)
    try:
        style.theme_use("clam")
    except tk.TclError:
        pass
    style.configure(
        "TButton", background=CARD_ALT, foreground=FG,
        borderwidth=0, relief=tk.FLAT, padding=(10, 5),
        font=UI_FONT_BOLD,
    )
    style.map(
        "TButton",
        background=[("disabled", PANEL), ("pressed", CARD_HIGHLIGHT), ("active", CARD_HIGHLIGHT)],
        foreground=[("disabled", MUTED), ("active", FG)],
    )
    style.configure(
        "TEntry", fieldbackground=CARD_ALT, foreground=FG,
        bordercolor=BORDER, lightcolor=GOLD_SOFT, darkcolor=BORDER,
        padding=(8, 4), relief=tk.FLAT,
    )
    style.map(
        "TEntry",
        bordercolor=[("focus", GOLD_SOFT)],
        lightcolor=[("focus", GOLD_SOFT)],
    )
    style.configure(
        "TCombobox", fieldbackground=CARD_ALT, background=CARD_ALT,
        foreground=FG, arrowcolor=GOLD_SOFT, bordercolor=BORDER,
        padding=(7, 4), relief=tk.FLAT,
    )
    style.map(
        "TCombobox",
        fieldbackground=[("readonly", CARD_ALT), ("focus", CARD_ALT)],
        foreground=[("readonly", FG)],
        bordercolor=[("focus", GOLD_SOFT)],
    )
    style.configure(
        "Treeview", background=CARD_ALT, fieldbackground=CARD_ALT,
        foreground=FG, borderwidth=0, rowheight=28, font=UI_FONT_SMALL,
    )
    style.map(
        "Treeview",
        background=[("selected", CARD_HIGHLIGHT)],
        foreground=[("selected", GOLD_SOFT)],
    )
    style.configure(
        "Treeview.Heading", background=CARD, foreground=MUTED,
        relief=tk.FLAT, borderwidth=0, padding=(8, 5),
        font=UI_FONT_BOLD,
    )
    style.configure(
        "Vertical.TScrollbar", background=PANEL_ALT,
        troughcolor=BG, arrowcolor=MUTED, borderwidth=0,
    )


def configure_fonts(root):
    """Set consistent defaults before any desktop widgets are created."""
    try:
        for name in (
            "TkDefaultFont", "TkTextFont", "TkMenuFont", "TkHeadingFont",
            "TkCaptionFont", "TkSmallCaptionFont", "TkIconFont",
            "TkTooltipFont",
        ):
            font = tkfont.nametofont(name, root=root)
            font.configure(family=UI_FONT_FAMILY, size=10)
        tkfont.nametofont("TkHeadingFont", root=root).configure(
            family=UI_FONT_FAMILY, size=11, weight="bold"
        )
        tkfont.nametofont("TkCaptionFont", root=root).configure(
            family=UI_FONT_FAMILY, size=10, weight="bold"
        )
    except (tk.TclError, RuntimeError):
        # Font defaults are cosmetic; never prevent the app from opening.
        return


PRESETS = {
    "Gold (default)": "#d4af37",
    "Champagne": "#e4c77a",
    "Antique gold": "#a87938",
}

# Temporary public-beta access: all released tools are free while users
# test OPOSITE. Standard, Pro and Pro Max are free during testing; Pro Ultra is not part of this release.
# Set this to False only when a paid-access launch is explicitly approved.
FREE_BETA_MODE = True
_FREE_BETA_TIERS = ("standard", "pro", "pro_max")

_DEFAULTS = {
    "accent": PRESETS["Gold (default)"],
    "recent_targets": [],
    "beginner_mode": False,
    "unlocked_tiers": list(_FREE_BETA_TIERS) if FREE_BETA_MODE else ["standard"],
    "license_key": "",
}


def _load() -> dict:
    try:
        with open(_CONFIG_FILE, "r", encoding="utf-8") as fh:
            data = json.load(fh)
        merged = dict(_DEFAULTS)
        merged.update(data)
        # Migrate the retired blue preset from older installs to signature gold.
        if str(merged.get("accent", "")).lower() == "#4fa8e0":
            merged["accent"] = _DEFAULTS["accent"]
        # Old test installs may have cached every tier before paid access
        # was enabled. Do not retain premium access without a verified key.
        if FREE_BETA_MODE:
            merged["unlocked_tiers"] = list(_FREE_BETA_TIERS)
        elif not merged.get("license_key"):
            merged["unlocked_tiers"] = ["standard"]
        return merged
    except Exception:
        return dict(_DEFAULTS)


def _save(data: dict):
    try:
        os.makedirs(_CONFIG_DIR, exist_ok=True)
        with open(_CONFIG_FILE, "w", encoding="utf-8") as fh:
            json.dump(data, fh, indent=2)
    except Exception:
        pass  # cosmetic/convenience only - never block the app over this


def get_accent() -> str:
    return _load().get("accent", _DEFAULTS["accent"])


def set_accent(hex_value: str):
    data = _load()
    data["accent"] = hex_value
    _save(data)


def get_beginner_mode() -> bool:
    return bool(_load().get("beginner_mode", False))


def set_beginner_mode(value: bool):
    data = _load()
    data["beginner_mode"] = bool(value)
    _save(data)


def is_free_beta() -> bool:
    """Whether all currently released tiers are free during public beta."""
    return FREE_BETA_MODE


def get_unlocked_tiers() -> list:
    if FREE_BETA_MODE:
        return list(_FREE_BETA_TIERS)
    return list(_load().get("unlocked_tiers", _DEFAULTS["unlocked_tiers"]))


def set_unlocked_tiers(tiers: list):
    data = _load()
    data["unlocked_tiers"] = sorted(set(tiers))
    _save(data)


def get_license_key() -> str:
    return _load().get("license_key", "")


def set_license_key(key: str):
    data = _load()
    data["license_key"] = key
    _save(data)


def get_recent_targets() -> list:
    return list(_load().get("recent_targets", []))


def add_recent_target(target: str):
    if not target:
        return
    data = _load()
    recents = [t for t in data.get("recent_targets", []) if t != target]
    recents.insert(0, target)
    data["recent_targets"] = recents[:5]
    _save(data)
