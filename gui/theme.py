"""
Small, shared settings store for the desktop app: accent color choice,
recently-used targets, and a "explain more" beginner mode flag. Kept as
plain JSON in the user's home folder so both oposite_gui.py and
tools_panel.py read the same values without importing each other.
"""

import json
import os
import tkinter as tk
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
