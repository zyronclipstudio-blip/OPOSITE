"""Read-only Android device security inventory through local Android Debug Bridge.

This replaces the former phone-number lookup. It inspects one Android device
that the person physically connects and explicitly authorizes through Android's
ADB trust prompt. It reads a fixed allowlist of system properties only.
It never reads user files, messages, contacts, photos, or app data.
"""

import os
import shutil
import subprocess
from pathlib import Path

from .base import ToolResult

_PROPERTIES = (
    ("ro.product.manufacturer", "Manufacturer"),
    ("ro.product.model", "Model"),
    ("ro.product.device", "Device codename"),
    ("ro.build.version.release", "Android version"),
    ("ro.build.version.sdk", "Android API level"),
    ("ro.build.version.security_patch", "Security patch level"),
    ("ro.build.type", "Build type"),
    ("ro.debuggable", "Debuggable build flag"),
    ("ro.secure", "Secure build flag"),
    ("ro.boot.verifiedbootstate", "Verified Boot state"),
    ("ro.boot.flash.locked", "Bootloader locked flag"),
    ("ro.adb.secure", "ADB authentication flag"),
)


def find_adb() -> str | None:
    """Find ADB on PATH or in standard Android SDK platform-tools folders."""
    for name in ("adb", "adb.exe"):
        found = shutil.which(name)
        if found:
            return found
    executable = "adb.exe" if os.name == "nt" else "adb"
    roots = [os.environ.get("ANDROID_HOME", ""), os.environ.get("ANDROID_SDK_ROOT", "")]
    local_app_data = os.environ.get("LOCALAPPDATA", "")
    if local_app_data:
        roots.append(str(Path(local_app_data) / "Android" / "Sdk"))
    home = Path.home()
    roots.extend((
        str(home / "AppData" / "Local" / "Android" / "Sdk"),
        str(home / "Android" / "Sdk"),
        str(home / "Library" / "Android" / "sdk"),
    ))
    seen = set()
    for root in roots:
        if not root:
            continue
        candidate = Path(root) / "platform-tools" / executable
        if str(candidate).casefold() in seen:
            continue
        seen.add(str(candidate).casefold())
        try:
            if candidate.is_file():
                return str(candidate)
        except OSError:
            continue
    return None


def _run_adb(command: list[str], timeout: int = 15):
    kwargs = {
        "capture_output": True, "text": True, "timeout": timeout,
        "stdin": subprocess.DEVNULL,
    }
    if os.name == "nt" and hasattr(subprocess, "CREATE_NO_WINDOW"):
        kwargs["creationflags"] = subprocess.CREATE_NO_WINDOW
    return subprocess.run(command, **kwargs)


def _error(message: str) -> ToolResult:
    return ToolResult(
        tool="phone_scan", target="connected Android device",
        ok=False, raw_output="", error=message,
    )


def scan(target: str) -> ToolResult:
    """Inspect exactly one ADB-authorized Android device using read-only commands."""
    if str(target or "").strip().lower() not in {
        "auto", "connected", "connected device", "android device"
    }:
        return _error(
            "Use 'auto' to inspect the only connected Android device. "
            "Disconnect other devices first; OPOSITE does not accept arbitrary device identifiers."
        )
    adb = find_adb()
    if not adb:
        return _error(
            "Android Platform Tools (ADB) is required. Install Platform Tools from "
            "Google's official page: https://developer.android.com/tools/releases/platform-tools "
            "and make sure adb is on PATH. OPOSITE will not enable USB debugging or approve a device for you."
        )
    try:
        listing = _run_adb([adb, "devices", "-l"])
    except subprocess.TimeoutExpired:
        return _error("ADB did not respond while checking connected devices.")
    except OSError:
        return _error("ADB could not be started. Check the local Platform Tools installation.")
    if listing.returncode != 0:
        return _error("ADB could not list devices. Check the local Platform Tools installation.")

    devices = []
    for line in (listing.stdout or "").splitlines():
        fields = line.split()
        if len(fields) >= 2 and fields[1] in {"device", "unauthorized", "offline"}:
            devices.append((fields[0], fields[1]))
    if not devices:
        return _error(
            "No Android device is visible to ADB. Connect your phone by USB, enable USB debugging "
            "on the phone, then run the check again."
        )
    if len(devices) != 1:
        return _error(
            "More than one Android device is attached. Disconnect the other devices so OPOSITE "
            "can inspect exactly one phone without guessing."
        )
    serial, state = devices[0]
    if state == "unauthorized":
        return _error(
            "The phone has not authorized this computer. Unlock the phone and approve its "
            "Android USB debugging trust prompt yourself, then run the check again."
        )
    if state == "offline":
        return _error("The Android device is offline to ADB. Reconnect it and try again.")
    if state != "device":
        return _error("ADB did not report the Android device as ready.")

    values, unavailable = {}, []
    for prop, label in _PROPERTIES:
        try:
            result = _run_adb([adb, "-s", serial, "shell", "getprop", prop], timeout=10)
        except (OSError, subprocess.TimeoutExpired):
            unavailable.append(label)
            continue
        if result.returncode != 0:
            unavailable.append(label)
            continue
        values[prop] = (result.stdout or "").strip()
    if not any(values.values()):
        return _error(
            "ADB connected, but OPOSITE could not read the approved system properties. "
            "Check the phone connection and Android USB debugging authorization."
        )

    findings = [
        f"{label}: {values.get(prop) or 'Not reported'}"
        for prop, label in _PROPERTIES
    ]
    risks = []
    if values.get("ro.debuggable") == "1":
        risks.append("The Android build is marked debuggable.")
    if values.get("ro.secure") == "0":
        risks.append("The Android build reports its secure-build flag as disabled.")
    if values.get("ro.adb.secure") == "0":
        risks.append("ADB authentication is reported as disabled.")
    if values.get("ro.boot.flash.locked") == "0":
        risks.append("The bootloader reports an unlocked state.")
    boot_state = values.get("ro.boot.verifiedbootstate", "").strip().lower()
    if boot_state in {"orange", "red", "yellow"}:
        risks.append(f"Verified Boot reports the state '{boot_state}'.")
    if values.get("ro.build.type", "").strip().lower() in {"eng", "userdebug"}:
        risks.append("The device reports an engineering or user-debug build.")
    findings.append("")
    findings.extend(
        [f"Review: {item}" for item in risks] if risks else [
            "No insecure flags were reported by the properties checked. "
            "This is a limited configuration review, not a full security certification."
        ]
    )
    if unavailable:
        findings.append("Properties unavailable: " + ", ".join(unavailable))
    return ToolResult(
        tool="phone_scan", target="connected Android device",
        ok=True, raw_output="\n".join(findings), findings=findings,
    )
