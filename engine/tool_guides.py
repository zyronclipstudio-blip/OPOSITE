"""Evidence-backed per-package help data for the local Kali catalogue.

The guide never guesses an executable name or invents CLI flags. It reuses
only fixed, reviewed probes from the package verification catalogue and
shows package-file inspection as the universal way to discover installed
executables and man pages.
"""
from __future__ import annotations

import shlex
from typing import Any

from engine.kali_catalog import (
    KALI_MANUAL_PROBE_REASONS,
    KALI_SAFE_PROBES,
    KaliTool,
)


def build_tool_guide(tool: KaliTool) -> dict[str, Any]:
    """Build a tool-specific guide from verified package metadata."""
    package = tool.package
    probes = KALI_SAFE_PROBES.get(package, ())
    safe_checks = [
        {
            "argv": tuple(command),
            "display": " ".join(shlex.quote(part) for part in command),
            "kind": "help" if any(part in {"--help", "-h", "help"} for part in command[1:]) else "version",
        }
        for command, _accepted_codes in probes
    ]
    return {
        "package": package,
        "name": tool.name,
        "description": tool.description,
        "category": tool.category,
        "tier": tool.tier,
        "version": tool.version,
        "homepage": tool.homepage,
        "safe_checks": tuple(safe_checks),
        "manual_reason": KALI_MANUAL_PROBE_REASONS.get(package, ""),
        "package_files_command": f"dpkg-query -L {shlex.quote(package)}",
        "man_page_command": f"man {shlex.quote(package)}",
        "has_verified_cli_probe": bool(safe_checks),
    }
