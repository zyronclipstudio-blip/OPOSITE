"""
Small, shared settings store for the desktop app: accent color choice,
recently-used targets, and a "explain more" beginner mode flag. Kept as
plain JSON in the user's home folder so both oposite_gui.py and
tools_panel.py read the same values without importing each other.
"""

import json
import os

_CONFIG_DIR = os.path.join(os.path.expanduser("~"), ".oposite")
_CONFIG_FILE = os.path.join(_CONFIG_DIR, "settings.json")

PRESETS = {
    "Gold (default)": "#d4af37",
    "Emerald": "#3ec28f",
    "Crimson": "#e06060",
    "Azure": "#4fa8e0",
}

_DEFAULTS = {
    "accent": PRESETS["Gold (default)"],
    "recent_targets": [],
    "beginner_mode": False,
}


def _load() -> dict:
    try:
        with open(_CONFIG_FILE, "r", encoding="utf-8") as fh:
            data = json.load(fh)
        merged = dict(_DEFAULTS)
        merged.update(data)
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
