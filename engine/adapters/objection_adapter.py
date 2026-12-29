"""Read-only Android Activity enumeration through the local Objection CLI.

This adapter intentionally exposes one fixed command and USB transport only.
It does not accept arbitrary Objection commands, script files, spawn requests,
or network connection flags.
"""

import re
import subprocess

from .base import ToolResult, check_binary, run

_PACKAGE_ID = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)+$")


def scan_activities(target: str) -> ToolResult:
    package_id = str(target or "").strip()
    if not _PACKAGE_ID.fullmatch(package_id):
        return ToolResult(
            tool="objection",
            target=package_id,
            ok=False,
            raw_output="",
            error="Enter a valid Android package name, such as com.example.app.",
        )

    if not check_binary("objection"):
        return ToolResult(
            tool="objection",
            target=package_id,
            ok=False,
            raw_output="",
            error="Objection is not installed. Use the Install action to install the official package; Python 3.11 or newer is required.",
        )

    command = [
        "objection",
        "--name",
        package_id,
        "run",
        "android",
        "hooking",
        "list",
        "activities",
    ]
    try:
        proc = run(command, timeout=120)
    except subprocess.TimeoutExpired:
        return ToolResult(
            tool="objection",
            target=package_id,
            ok=False,
            raw_output="",
            error="Android Activity enumeration exceeded 120 seconds and was stopped.",
        )
    except Exception:
        return ToolResult(
            tool="objection",
            target=package_id,
            ok=False,
            raw_output="",
            error="Objection could not start. Check the local installation, USB connection, and Frida Server or Gadget on the authorized device.",
        )

    output = proc.stdout or ""
    error = (proc.stderr or "").strip()
    if proc.returncode != 0 and not error:
        error = f"Objection exited with code {proc.returncode}. Confirm the app is running and Frida is available on the connected device."

    return ToolResult(
        tool="objection",
        target=package_id,
        ok=proc.returncode == 0,
        raw_output=output,
        findings=[line.strip() for line in output.splitlines() if line.strip()],
        error=error,
    )
