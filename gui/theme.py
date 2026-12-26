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

# Flip this to False once Pro / Pro Max are actually ready to sell -
# while it's True, every tier is unlocked for everyone by default so
# the whole app can be tested end to end before real payment is wired
# up. This does not touch the website's checkout/verify code at all;
# it only decides what a fresh install defaults to on this machine.
TESTING_MODE = False

_DEFAULTS = {
    "accent": PRESETS["Gold (default)"],
    "recent_targets": [],
    "beginner_mode": False,
    "unlocked_tiers": ["standard", "pro", "pro_max"] if TESTING_MODE else ["standard"],
    "license_key": "",
    "workspace_path": "",
}


def _load() -> dict:
    try:
        with open(_CONFIG_FILE, "r", encoding="utf-8") as fh:
            data = json.load(fh)
        merged = dict(_DEFAULTS)
        merged.update(data)
        # Old test installs may have cached every tier before paid access
        # was enabled. Do not retain premium access without a verified key.
        if not merged.get("license_key"):
            merged["unlocked_tiers"] = ["standard"]
        return merged
    except Exception:
        return dict(_DEFAULTS)


def _save(data: dict) -> bool:
    try:
        os.makedirs(_CONFIG_DIR, exist_ok=True)
        temporary = _CONFIG_FILE + ".tmp"
        with open(temporary, "w", encoding="utf-8") as fh:
            json.dump(data, fh, indent=2)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(temporary, _CONFIG_FILE)
        return True
    except Exception:
        try:
            if os.path.exists(_CONFIG_FILE + ".tmp"):
                os.remove(_CONFIG_FILE + ".tmp")
        except OSError:
            pass
        return False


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


def get_unlocked_tiers() -> list:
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


def get_workspace_path() -> str:
    """Return the configured local project workspace, or an empty string."""
    value = _load().get("workspace_path", "")
    if not isinstance(value, str) or not value.strip():
        return ""
    path = os.path.abspath(os.path.expandvars(os.path.expanduser(value.strip())))
    return path if os.path.isdir(path) else ""


def set_workspace_path(path: str) -> str:
    """Persist an existing local workspace folder and return its canonical path."""
    if not isinstance(path, str) or not path.strip():
        raise ValueError("Choose a workspace folder first.")
    resolved = os.path.realpath(os.path.abspath(os.path.expandvars(os.path.expanduser(path.strip()))))
    if not os.path.isdir(resolved):
        raise ValueError("The workspace folder does not exist or is not a directory.")
    data = _load()
    data["workspace_path"] = resolved
    if not _save(data):
        raise OSError("OPOSITE could not save the workspace setting.")
    return resolved
