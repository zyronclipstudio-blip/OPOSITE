"""Adapter for wpscan - WordPress-specific security scanning.

Checks a WordPress site for outdated plugins, themes, and core
versions with known vulnerabilities, exposed usernames, and other
WordPress-specific misconfigurations.
"""

import json
import subprocess
from .base import ToolResult, check_binary, run


def scan(target: str, options: dict | None = None) -> ToolResult:
    if not check_binary("wpscan"):
        return ToolResult(
            tool="wpscan", target=target, ok=False, raw_output="",
            error="wpscan is not installed. Install with: sudo gem install wpscan",
        )

    options = {} if options is None else options
    if not isinstance(options, dict) or set(options) - {"enumerate", "plugins_detection"}:
        return ToolResult(tool="wpscan", target=target, ok=False, raw_output="", error="Unsupported WPScan options were supplied.")
    allowed_enumerations = {"vp", "ap", "vt", "at", "cb", "dbe", "bf"}
    enumerate_items = options.get("enumerate", [])
    plugins_detection = options.get("plugins_detection")
    if (
        not isinstance(enumerate_items, list)
        or any(not isinstance(item, str) or item not in allowed_enumerations for item in enumerate_items)
        or len(enumerate_items) != len(set(enumerate_items))
    ):
        return ToolResult(tool="wpscan", target=target, ok=False, raw_output="", error="Choose WPScan enumeration from vulnerable/all plugins, vulnerable/all themes, config backups, database exports, or backup folders.")
    if plugins_detection is not None and (
        not isinstance(plugins_detection, str) or plugins_detection not in {"passive", "mixed"}
    ):
        return ToolResult(tool="wpscan", target=target, ok=False, raw_output="", error="WPScan plugin detection must be passive or mixed. Aggressive detection is not exposed.")
    if plugins_detection and not any(item in enumerate_items for item in {"vp", "ap"}):
        return ToolResult(tool="wpscan", target=target, ok=False, raw_output="", error="Select plugin enumeration before choosing a plugin detection mode.")

    base_url = target if target.startswith(("http://", "https://")) else f"https://{target}"
    command = ["wpscan", "--url", base_url, "--no-banner", "--format", "json", "--no-update", "--random-user-agent"]
    if enumerate_items:
        command.extend(["--enumerate", ",".join(enumerate_items)])
    if plugins_detection:
        command.extend(["--plugins-detection", plugins_detection])

    try:
        proc = run(command, timeout=180 if enumerate_items else 120)
    except subprocess.TimeoutExpired:
        return ToolResult(
            tool="wpscan", target=target, ok=False, raw_output="",
            error="The WordPress scan exceeded its configured time limit and was stopped.",
        )
    except Exception as e:
        return ToolResult(tool="wpscan", target=target, ok=False, raw_output="", error=str(e))

    findings = []
    try:
        data = json.loads(proc.stdout)
        version = data.get("version", {})
        if isinstance(version, dict) and version.get("number"):
            findings.append(f"WordPress version: {version['number']}")
        plugins = data.get("plugins", {})
        for name, info in plugins.items():
            vulns = info.get("vulnerabilities", [])
            if vulns:
                findings.append(f"Plugin '{name}' has {len(vulns)} known vulnerability record(s)")
            else:
                findings.append(f"Plugin found: {name}")
        themes = data.get("main_theme", {})
        if isinstance(themes, dict) and themes.get("slug"):
            findings.append(f"Theme found: {themes['slug']}")
        for name, info in data.get("themes", {}).items():
            if isinstance(info, dict):
                vulns = info.get("vulnerabilities", [])
                if vulns:
                    findings.append(f"Theme '{name}' has {len(vulns)} known vulnerability record(s)")
                else:
                    findings.append(f"Theme found: {name}")
        users = data.get("users", {})
        for username in users:
            findings.append(f"Username found: {username}")
        for backup in data.get("config_backups", []) or []:
            findings.append(f"Configuration backup found: {backup}")
        for export in data.get("db_exports", []) or []:
            findings.append(f"Database export found: {export}")
        for folder in data.get("backup_dirs", []) or []:
            findings.append(f"Backup folder found: {folder}")
    except (json.JSONDecodeError, AttributeError):
        # wpscan may not produce clean JSON (e.g. target isn't WordPress at all)
        for line in proc.stdout.splitlines():
            line = line.strip()
            if line:
                findings.append(line)

    return ToolResult(
        tool="wpscan",
        target=target,
        ok=proc.returncode == 0,
        raw_output=proc.stdout,
        findings=findings,
        error=(proc.stderr.strip() or proc.stdout.strip()[-500:] or f"Exited with code {proc.returncode} and produced no output.") if proc.returncode != 0 else "",
    )
